package protocol

import (
	"slices"
	"strconv"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/uriref"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

const (
	nameScoping         = "Scoping"
	nameProxyCount      = "ProxyCount"
	nameIDPList         = "IDPList"
	nameIDPEntry        = "IDPEntry"
	nameProviderID      = "ProviderID"
	nameEntryName       = "Name"
	nameEntryLocation   = "Loc"
	nameRequesterID     = "RequesterID"
	nameGetComplete     = "GetComplete"
	maximumProxyPeers   = 16
	maximumRequesterIDs = 16
)

// IDPEntry carries one advisory identity provider entry. Location and display
// name are metadata hints. They do not authorize any network request.
type IDPEntry struct {
	ProviderID string
	Name       string
	Location   string
}

// Scoping contains authenticated proxy restrictions and request context. A nil
// ProxyCount leaves the hop count unspecified. GetComplete is carried as an
// opaque URI reference and is never dereferenced by these APIs.
type Scoping struct {
	ProxyCount   *uint16
	IDPList      []IDPEntry
	GetComplete  string
	RequesterIDs []string
}

// CloneScoping snapshots proxy context and its optional fields.
func CloneScoping(s *Scoping) *Scoping {
	if s == nil {
		return nil
	}

	cloned := *s
	cloned.IDPList = slices.Clone(s.IDPList)

	cloned.RequesterIDs = slices.Clone(s.RequesterIDs)
	if s.ProxyCount != nil {
		cloned.ProxyCount = new(*s.ProxyCount)
	}

	return &cloned
}

func validateScoping(s *Scoping) error {
	if len(s.IDPList) > maximumProxyPeers || len(s.RequesterIDs) > maximumRequesterIDs ||
		s.GetComplete != "" && (len(s.IDPList) == 0 || !validProxyHint(s.GetComplete)) {
		return ErrProfile
	}

	providers := make([]string, 0, len(s.IDPList))
	for _, entry := range s.IDPList {
		if len(entry.Name) > maximumURITextBytes || entry.Location != "" && !validProxyHint(entry.Location) {
			return ErrProfile
		}

		providers = append(providers, entry.ProviderID)
	}

	if _, err := profile.CloneEntityAllowlist(providers); err != nil {
		return ErrProfile
	}

	if _, err := profile.CloneEntityAllowlist(s.RequesterIDs); err != nil {
		return ErrProfile
	}

	return nil
}

func validProxyHint(value string) bool {
	return value != "" && len(value) <= maximumURITextBytes && uriref.Validate(value) == nil
}

func appendScoping(root *tree.Node, s *Scoping) error {
	if s == nil {
		return nil
	}

	if err := validateScoping(s); err != nil {
		return err
	}

	n := xmlutil.Node(prefixProtocol, ProtocolNamespace, nameScoping)
	if s.ProxyCount != nil {
		xmlutil.Set(n, nameProxyCount, strconv.FormatUint(uint64(*s.ProxyCount), 10))
	}

	if len(s.IDPList) != 0 {
		list := xmlutil.Node(prefixProtocol, ProtocolNamespace, nameIDPList)
		for _, entry := range s.IDPList {
			x := xmlutil.Node(prefixProtocol, ProtocolNamespace, nameIDPEntry)
			xmlutil.Set(x, nameProviderID, entry.ProviderID)

			if entry.Name != "" {
				xmlutil.Set(x, nameEntryName, entry.Name)
			}

			if entry.Location != "" {
				xmlutil.Set(x, nameEntryLocation, entry.Location)
			}

			xmlutil.Add(list, x)
		}

		appendProxyText(list, prefixProtocol, ProtocolNamespace, nameGetComplete, s.GetComplete)
		xmlutil.Add(n, list)
	}

	for _, requester := range s.RequesterIDs {
		appendProxyText(n, prefixProtocol, ProtocolNamespace, nameRequesterID, requester)
	}

	xmlutil.Add(root, n)

	return nil
}

func appendProxyText(root *tree.Node, prefix, namespace, name, value string) {
	if value != "" {
		n := xmlutil.Node(prefix, namespace, name)
		xmlutil.Text(n, value)
		xmlutil.Add(root, n)
	}
}

func readScoping(e document.Element) (*Scoping, error) {
	if xmlutil.Attrs(e, nil, []string{nameProxyCount}) != nil {
		return nil, ErrProfile
	}

	s := &Scoping{}

	if raw, present := e.Attribute(document.Name{Local: nameProxyCount}); present {
		count, err := profile.Index(raw)
		if err != nil {
			return nil, ErrProfile
		}

		s.ProxyCount = &count
	}

	children, err := xmlutil.Children(e)
	if err != nil || len(children) > maximumRequesterIDs+1 {
		return nil, ErrProfile
	}

	if len(children) != 0 && children[0].Name() == xmlutil.Name(ProtocolNamespace, nameIDPList) {
		s.IDPList, s.GetComplete, err = readIDPList(children[0])
		if err != nil {
			return nil, err
		}

		children = children[1:]
	}

	for _, child := range children {
		if child.Name() != xmlutil.Name(ProtocolNamespace, nameRequesterID) {
			return nil, ErrProfile
		}

		requester, err := xmlutil.Simple(child, maximumURITextBytes)
		if err != nil {
			return nil, err
		}

		s.RequesterIDs = append(s.RequesterIDs, requester)
	}

	if err := validateScoping(s); err != nil {
		return nil, err
	}

	return s, nil
}

func readIDPList(e document.Element) ([]IDPEntry, string, error) {
	children, err := xmlutil.Children(e)
	if xmlutil.Attrs(e, nil, nil) != nil || err != nil || len(children) == 0 || len(children) > maximumProxyPeers+1 {
		return nil, "", ErrProfile
	}

	var getComplete string
	if last := children[len(children)-1]; last.Name() == xmlutil.Name(ProtocolNamespace, nameGetComplete) {
		getComplete, err = xmlutil.Simple(last, maximumURITextBytes)
		if err != nil || !validProxyHint(getComplete) {
			return nil, "", ErrProfile
		}

		children = children[:len(children)-1]
	}

	if len(children) == 0 || len(children) > maximumProxyPeers {
		return nil, "", ErrProfile
	}

	entries := make([]IDPEntry, 0, len(children))
	for _, child := range children {
		if child.Name() != xmlutil.Name(ProtocolNamespace, nameIDPEntry) ||
			xmlutil.Attrs(child, []string{nameProviderID}, []string{nameEntryName, nameEntryLocation}) != nil || !xmlutil.EmptyContent(child) {
			return nil, "", ErrProfile
		}

		entries = append(entries, IDPEntry{ProviderID: xmlutil.Attr(child, nameProviderID), Name: xmlutil.Attr(child, nameEntryName), Location: xmlutil.Attr(child, nameEntryLocation)})
	}

	return entries, getComplete, nil
}
