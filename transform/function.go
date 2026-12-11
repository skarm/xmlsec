package transform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/transform/internal/xslt"
)

// Function registers an application callback with fixed arity. Name must use an
// application namespace; XPath, XML and XSLT standard namespaces are reserved.
// Each parameter and the result have the generic XPath type item()*.
type Function struct {
	// Name is the function's expanded name in an application namespace.
	Name Name
	// Arity is the fixed number of arguments accepted by Call, including zero.
	Arity int
	// Call receives immutable arguments and may run concurrently. It must honor
	// cancellation; returned errors propagate to XPath or XSLT execution.
	Call func(context.Context, []Sequence) (Sequence, error)
}

func (e *Engine) registerFunctions(functions []Function) error {
	e.functions = make(map[xpath.QualifiedName]xpath.Function, len(functions))

	e.functionNames = make(map[string]xpath.Function, len(functions))
	for _, fn := range functions {
		if !xpath.ValidNCName(fn.Name.Local) || reservedFunctionNamespace(fn.Name.Space) || fn.Arity < 0 || fn.Arity > e.limits.MaxNodes || fn.Call == nil {
			return fmt.Errorf("%w: invalid application function", ErrInput)
		}

		name := xpath.QualifiedName{URI: fn.Name.Space, Name: fn.Name.Local}
		if _, exists := e.functions[name]; exists {
			return fmt.Errorf("%w: duplicate application function", ErrInput)
		}

		native := &applicationFunction{definition: fn, limits: e.limits, resultType: xdm.SequenceType{ItemTest: xdm.AnyItemTest{}, Occurrence: xdm.OccurrenceZeroOrMore}}
		e.functions[name], e.functionNames[expandedName(fn.Name)] = native, native
	}

	return nil
}

func (e *Engine) languageContext(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, languageLimitsKey{}, e.limits)

	resources := xslt.InvocationResources{
		Collections: e.collectionResolver(), ParseOptions: e.languageParseOptions(),
		MaxResourceBytes: int64(e.limits.MaxInputBytes),
		Schema:           e.schema, LegacyExtensions: e.xsltLegacyExtensions,
	}
	if e.resolver != nil {
		resources.URIResolver = resourceAdapter{engine: e}
	}

	if e.packages != nil {
		resources.Packages = packageAdapter{engine: e}
	}

	ctx = xslt.WithInvocationResources(ctx, resources)
	ctx = xpath.WithInvocationScope(ctx)
	ctx = xpath.WithTextResourceCacheLimit(ctx, e.limits.MaxResourceBytes)
	ctx = xpath.WithXMLSchemaVersion(ctx, int(e.xmlSchemaVersion))

	ctx = xslt.WithAssertions(ctx, e.xsltAssertions)
	if e.xsltDynamicEvaluationDisabled {
		ctx = xslt.WithDynamicEvaluationDisabled(ctx)
	}
	// Compilation may evaluate static expressions. Give them the same explicit
	// collection policy and deterministic diagnostic defaults as runtime calls.
	ctx = xpath.WithEvaluationContext(ctx, xpath.EvaluationContext{CurrentTime: time.Now().UTC(), Timezone: time.UTC, Trace: io.Discard, Collections: e.collectionResolver()})
	ctx = xslt.WithTransformProgramLimit(ctx, e.limits.MaxProgramBytes)

	return xpath.WithFunctions(ctx, e.functions)
}

func (e *Engine) transformFunction(baseURI string) xpath.Function {
	options := []xslt.TransformOption{
		xslt.WithTransformBaseURI(baseURI), xslt.WithTransformParseOptions(e.languageParseOptions()),
		xslt.WithTransformMaxResourceBytes(int64(e.limits.MaxInputBytes)),
		xslt.WithTransformCollectionResolver(e.collectionResolver()),
	}
	if e.resolver != nil {
		options = append(options, xslt.WithTransformURIResolver(resourceAdapter{engine: e}))
	}

	if e.packages != nil {
		options = append(options, xslt.WithTransformPackageResolver(packageAdapter{engine: e}))
	}

	return xpathTransformFunction{TypedFunctionByArity: xslt.TransformFunction(options...)}
}

func reservedFunctionNamespace(uri string) bool {
	switch uri {
	case "", lexicon.NamespaceXML, lexicon.NamespaceXMLNS, lexicon.NamespaceXSLT,
		xpath.NSFn, xpath.NSMath, xpath.NSMap, xpath.NSArray, xpath.NSErr, xpath.NSXS, lexicon.NamespaceXSI:
		return true
	default:
		return false
	}
}

type xpathTransformFunction struct{ xpath.TypedFunctionByArity }

func (f xpathTransformFunction) Call(ctx context.Context, arguments []xdm.Sequence) (xdm.Sequence, error) {
	result, err := f.TypedFunctionByArity.Call(ctx, arguments)
	if err == nil {
		return result, nil
	}

	wrapped := xsltError("fn:transform", err)
	if detail, ok := errors.AsType[*xslt.XSLTError](err); ok && detail.Code != "" {
		return nil, &xdm.Error{Code: detail.CodeQName().Local, QualifiedCode: detail.CodeQName(), Message: detail.Message, Cause: wrapped}
	}

	return nil, wrapped
}

type applicationFunction struct {
	definition Function
	limits     Limits
	resultType xdm.SequenceType
}

type languageLimitsKey struct{}

func (f *applicationFunction) MinArity() int { return f.definition.Arity }

func (f *applicationFunction) MaxArity() int { return f.definition.Arity }

// FuncParamTypes returns nil because generic item()* parameters need no conversion
// or arity-sized metadata slice.
func (f *applicationFunction) FuncParamTypes() []xdm.SequenceType { return nil }

func (f *applicationFunction) FuncReturnType() *xdm.SequenceType { return &f.resultType }

func (f *applicationFunction) Call(ctx context.Context, arguments []xdm.Sequence) (xdm.Sequence, error) {
	if err := xpath.Charge(ctx, len(arguments)+1); err != nil {
		return nil, executionControlCause(err)
	}

	limits := f.limits
	if current, ok := ctx.Value(languageLimitsKey{}).(Limits); ok {
		limits = current
	}

	checker := sequenceChecker{ctx: ctx, limits: limits, input: true}

	args := make([]Sequence, len(arguments))
	for i, arg := range arguments {
		before := checker.count
		if err := checker.walk(arg, 0); err != nil {
			return nil, executionControlCause(err)
		}

		// Validation is bounded by MaxNodes; charge that work before cloning
		// the argument or allowing the application callback to run.
		if err := xpath.Charge(ctx, checker.count-before); err != nil {
			return nil, executionControlCause(err)
		}

		if err := chargeCallbackArgumentCopies(ctx, arg); err != nil {
			return nil, executionControlCause(err)
		}

		args[i] = ownSequence(arg)
	}

	result, err := f.definition.Call(ctx, args)
	if err != nil {
		return nil, executionControlCause(err)
	}

	checker = sequenceChecker{ctx: ctx, limits: limits, input: true}
	if err := checker.walk(result.items, 0); err != nil {
		return nil, executionControlCause(err)
	}

	if err := xpath.Charge(ctx, checker.count); err != nil {
		return nil, executionControlCause(err)
	}

	if err := xpath.ChargeString(ctx, checker.size); err != nil {
		return nil, executionControlCause(err)
	}

	return xdm.CloneSequence(result.items), nil
}

// Immutable map/array entries and scalar strings are shared by CloneSequence.
// Charge only top-level atomic payloads that CloneItem actually duplicates.
func chargeCallbackArgumentCopies(ctx context.Context, argument xdm.Sequence) error {
	for item := range xdm.SequenceItems(argument) {
		if err := ctx.Err(); err != nil {
			return err
		}

		value, ok := item.(xdm.AtomicValue)
		if !ok {
			continue
		}

		switch value.Value.(type) {
		case *big.Int, *big.Rat, *xdm.FloatValue:
			if err := xpath.ChargeNumber(ctx, value); err != nil {
				return err
			}
		case []byte, xdm.Duration, *xdm.Duration:
			text, err := lexical(value)
			if err != nil {
				return err
			}

			if err := xpath.ChargeString(ctx, len(text)); err != nil {
				return err
			}
		}
	}

	return nil
}
