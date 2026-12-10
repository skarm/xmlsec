package xslt

import (
	"context"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

func (ec *execContext) prepareSourceStreamPath(ctx context.Context, plan *sourceStreamPlan) ([]tree.RecordStep, error) {
	if plan.constructor != nil && plan.constructor.aggregate != nil {
		plan = plan.constructor.aggregate
	}

	if len(plan.predicates) == 0 {
		return plan.path, nil
	}

	path := slices.Clone(plan.path)
	for _, predicate := range plan.predicates {
		values, err := ec.streamAttributeComparisonValues(ctx, predicate.Variable)
		if err != nil {
			return nil, err
		}

		compare, err := xpath.ResolveCollationCompareFunc(predicate.Collation)
		if err != nil {
			return nil, err
		}

		path[predicate.Step].MatchAttributes = streamAttributeMatcher(ctx, predicate.Attribute, values, compare)
	}

	return path, nil
}

func (ec *execContext) streamAttributeComparisonValues(ctx context.Context, variable string) ([]string, error) {
	value, found, err := ec.ResolveVariable(ctx, variable)
	if err != nil {
		return nil, err
	}

	if !found {
		return nil, xpath.UndefinedVariableError(variable, ec.effectiveStylesheet().xpathVersion())
	}

	atoms, err := xpath.FnAtomize(ctx, value)
	if err != nil {
		if failure := preserveControlFailure(ctx, err); failure != nil {
			return nil, failure
		}

		return nil, ErrSourceStreamingUnavailable
	}

	values := make([]string, 0, len(atoms))
	for _, atom := range atoms {
		switch atom.TypeName {
		case xdm.TypeString, xdm.TypeAnyURI, xdm.TypeUntypedAtomic:
		default:
			if !xdm.IsStringDerived(atom.TypeName) && !xdm.IsStringDerived(atom.BaseType) {
				return nil, ErrSourceStreamingUnavailable
			}
		}

		values = append(values, atom.StringVal())
	}

	return values, nil
}

func streamAttributeMatcher(ctx context.Context, selected tree.RecordStep, values []string, compare func(string, string) int) func([]tree.Attribute) (bool, error) {
	return func(attributes []tree.Attribute) (bool, error) {
		for _, attribute := range attributes {
			if !streamStepMatches(selected, attribute.Name) {
				continue
			}

			lexical := attribute.Value
			if attribute.Name == (tree.Name{Space: tree.XMLNamespace, Local: lexicon.AttrID}) {
				lexical = xmlchar.CollapseSpace(lexical)
			}

			for _, value := range values {
				if err := xpath.Charge(ctx, 1); err != nil {
					return false, err
				}

				if compare(lexical, value) == 0 {
					return true, nil
				}
			}
		}

		return false, nil
	}
}
