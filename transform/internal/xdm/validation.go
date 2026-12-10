package xdm

// ValidatedValue holds the result of atomizing one schema-validated node.
// Available is false for types without a typed value. A nil Items slice with
// Available true represents the empty sequence.
type ValidatedValue struct {
	Items     []AtomicValue
	Available bool
	// Normalized is defined for schema simple content and validated attributes.
	Normalized *string
}

// DocumentValidation is immutable metadata for one verified XDM view.
// Identity identifies the configured schema that produced the validation.
type DocumentValidation struct {
	Identity    any
	Annotations map[Node]string
	Values      map[Node]*ValidatedValue
	Nilled      map[Node]struct{}
	IDNodes     map[Node]struct{}
	IDRefNodes  map[Node]struct{}
}

// NewDocumentValidation allocates metadata for a private document view.
func NewDocumentValidation(identity any) *DocumentValidation {
	return &DocumentValidation{
		Identity: identity, Annotations: make(map[Node]string), Values: make(map[Node]*ValidatedValue),
		Nilled: make(map[Node]struct{}), IDNodes: make(map[Node]struct{}), IDRefNodes: make(map[Node]struct{}),
	}
}

// CopyValidationElements remaps annotations between matching XML subtrees.
// Namespace declarations can differ between the source and its copy.
func (v *DocumentValidation) CopyValidationElements(target *DocumentValidation, source, destination *Element) {
	v.copyNode(target, source, destination)

	for _, attr := range source.Attributes() {
		if newAttr := destination.GetAttributeNodeNS(attr.LocalName(), attr.URI()); newAttr != nil {
			v.copyNode(target, attr, newAttr)
		}
	}

	next := destination.FirstChild()
	for child := range ChildElements(source) {
		for next != nil && next.Type() != ElementNode {
			next = next.NextSibling()
		}

		newChild, ok := next.(*Element)
		if !ok {
			break
		}

		v.CopyValidationElements(target, child, newChild)

		next = next.NextSibling()
	}
}

func (v *DocumentValidation) copyNode(target *DocumentValidation, source, destination Node) {
	if annotation, ok := v.Annotations[source]; ok {
		target.Annotations[destination] = annotation
	}

	if value, ok := v.Values[source]; ok {
		target.Values[destination] = value
	}

	if _, ok := v.Nilled[source]; ok {
		target.Nilled[destination] = struct{}{}
	}

	if _, ok := v.IDNodes[source]; ok {
		target.IDNodes[destination] = struct{}{}
	}

	if _, ok := v.IDRefNodes[source]; ok {
		target.IDRefNodes[destination] = struct{}{}
	}
}

// SetValidation attaches owned metadata to a private view before publication.
func (d *Document) SetValidation(validation *DocumentValidation) {
	if d != nil && !d.readOnly.Load() {
		d.validation = validation
	}
}

// Validation returns immutable metadata for this view, if explicitly validated.
func (d *Document) Validation() *DocumentValidation {
	if d == nil {
		return nil
	}

	return d.validation
}
