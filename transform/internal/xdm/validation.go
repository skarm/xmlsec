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
