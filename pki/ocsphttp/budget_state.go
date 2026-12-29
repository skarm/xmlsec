package ocsphttp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"time"

	"github.com/skarm/xmlsec/internal/dirlock"
	"github.com/skarm/xmlsec/pki"
)

const stateName = "budget.v1"

type budgetState struct {
	Version                              int
	Window, Reservation                  time.Duration
	MaxRequests, MaxPerIP, MaxConcurrent int
	Remaining                            time.Duration
	Stats                                RequestStats
	Peers                                map[netip.Addr]int
	ID                                   [32]byte `json:",omitzero"`
}

func (o *persistentOwner) policy() budgetState {
	l := o.limits

	return budgetState{
		Version: 1, ID: o.id, Window: l.Window, Reservation: o.maxReservation,
		MaxRequests: l.MaxRequests, MaxPerIP: l.MaxPerIP, MaxConcurrent: l.MaxConcurrent,
	}
}

func (o *persistentOwner) save() error {
	state := o.policy()
	state.Stats = o.stats

	state.Peers = o.peers
	if o.used != 0 {
		state.Remaining = max(0, state.Window-o.elapsed-time.Since(o.start))
		if state.Remaining == 0 {
			state.Peers = map[netip.Addr]int{}
		}
	}

	body, err := json.Marshal(state)
	if err != nil {
		return err
	}

	sum := sha256.Sum256(body)

	body = append(body, sum[:]...)
	if o.anchor == nil {
		return o.write(stateName, body)
	}

	name := anchorName

	if o.witness != nil {
		if err := o.witness.write(witnessName, body); err != nil {
			return err
		}

		name = secondaryName
	}

	if err := o.anchor.write(name, body); err != nil {
		return err
	}

	return o.write(mirrorName, body)
}

func (d *budgetDirectory) write(name string, data []byte) error {
	tmp := name + ".tmp"
	// Only the lock holder may discard an incomplete, unpublished snapshot.
	if err := d.root.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	f, err := d.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}

	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}

	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}

	if err := d.root.Rename(tmp, name); err != nil {
		return err
	}

	return d.dir.Sync()
}

func (o *persistentOwner) restore(d *budgetDirectory, name string) error {
	info, err := d.root.Lstat(name)
	if err != nil {
		return err
	}
	// Bound decoding by the configured number of possible peers.
	if !info.Mode().IsRegular() || !dirlock.Private(info, 0o600) || info.Size() <= sha256.Size || (info.Size()-1024)/80 > int64(o.limits.MaxRequests) {
		return pki.ErrPolicy
	}

	data, err := d.root.ReadFile(name)
	if err != nil {
		return err
	}

	if int64(len(data)) != info.Size() {
		return pki.ErrPolicy
	}

	body := data[:len(data)-sha256.Size]
	sum := sha256.Sum256(body)

	var state budgetState
	if !bytes.Equal(sum[:], data[len(body):]) || json.Unmarshal(body, &state) != nil {
		return pki.ErrPolicy
	}
	// Require the canonical encoding, exact configuration and all fields.
	want := o.policy()
	want.Remaining, want.Stats, want.Peers = state.Remaining, state.Stats, state.Peers

	encoded, err := json.Marshal(want)
	if err != nil || !bytes.Equal(body, encoded) || state.Peers == nil ||
		state.Remaining < 0 || state.Remaining > want.Window ||
		state.Stats.InFlight < 0 || state.Stats.InFlight > want.MaxConcurrent ||
		uint64(state.Stats.InFlight) > state.Stats.Accepted {
		return pki.ErrPolicy
	}

	for addr, n := range state.Peers {
		if !addr.IsValid() || addr.Is4In6() || addr.Zone() != "" || n <= 0 || n > want.MaxPerIP || n > want.MaxRequests-o.used {
			return pki.ErrPolicy
		}

		o.used += n
	}

	if o.used < 0 || (o.used == 0) != (state.Remaining == 0) || uint64(o.used) > state.Stats.Accepted {
		return pki.ErrPolicy
	}

	now := time.Now()
	o.start = now
	o.elapsed = want.Window - state.Remaining
	o.stats, o.peers = state.Stats, state.Peers
	o.recovered = state.Stats.InFlight
	o.reopened = now

	return nil
}
