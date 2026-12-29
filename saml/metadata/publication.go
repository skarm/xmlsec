package metadata

import (
	"context"
)

// PublicationVersion binds a positive generation to the SHA-256 digest
// of one exact signed EntityDescriptor (HTTP response body after decoding).
type PublicationVersion struct {
	Generation uint64
	SHA256     [32]byte
}

// Publication is supplied by a trusted control plane independent of the
// fetched metadata. Increment Generation when changing bytes or publisher
// policy. Never derive the verifier from keys inside the fetched descriptor.
type Publication struct {
	Version  PublicationVersion
	Verifier *Verifier
}

func (v PublicationVersion) valid() bool {
	return v.Generation != 0 && v.SHA256 != [32]byte{}
}

func (r *RefreshingResolver) readPolicy(ctx context.Context) (Publication, error) {
	p, err := r.config.Publication(ctx, r.config.Source.EntityID)
	if err != nil {
		return Publication{}, err
	}

	if err := ctx.Err(); err != nil {
		return Publication{}, err
	}

	v := p.Version
	if p.Verifier == nil || len(p.Verifier.keys) == 0 || !v.valid() ||
		v.Generation < r.floor.Generation || v.Generation == r.floor.Generation && v != r.floor {
		return Publication{}, ErrMetadata
	}

	r.floor = v

	return p, nil
}

// CurrentVersion returns the last published version while the descriptor
// and all its roles are fresh. Unversioned configurations return ErrMetadata.
func (r *RefreshingResolver) CurrentVersion() (PublicationVersion, error) {
	if r == nil || r.config.Publication == nil {
		return PublicationVersion{}, ErrMetadata
	}

	now := r.config.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.current == nil || now.IsZero() || !now.Before(r.current.refreshDeadline()) {
		return PublicationVersion{}, ErrExpired
	}

	return r.currentVersion, nil
}
