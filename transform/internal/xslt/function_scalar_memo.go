package xslt

import (
	"context"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

const (
	// The cache is optional scratch space with its own retention bounds.
	// At most two short strings are retained per entry.
	maxScalarMemoEntries   = 4096
	maxScalarMemoString    = 128
	maxScalarMemoFunctions = 16
	maxScalarMemoASTNodes  = 128
)

type scalarMemoPlan struct {
	dependencies []funcKey
}

type scalarMemoKey struct {
	function *xslFunction
	number   int64
	value    string
	text     bool
}

// An atomic result has no node identity to refresh. The allowed AST forms use
// only the function argument, fixed literals, and functions checked for effects
// below. Other bodies continue to follow explicit XSLT caching options.
func compileScalarMemo(fn *xslFunction, elem *xdm.Element) *scalarMemoPlan {
	if fn.OwnerPackage != nil || len(fn.Params) != 1 || len(fn.Body) != 1 || fn.returnType == nil {
		return nil
	}

	if _, explicitCache := elem.GetAttribute(nameCache); explicitCache {
		return nil
	}

	if fn.NewEachTime != "" || fn.returnType.Occurrence != xdm.OccurrenceExactlyOne {
		return nil
	}

	atomic, ok := fn.returnType.ItemTest.(xdm.AtomicOrUnionType)
	if !ok || !scalarMemoDeclaration(atomic.Name) {
		return nil
	}

	sequence, ok := fn.Body[0].(*xslSequenceInst)
	if !ok || sequence.Select == nil || sequence.Select.AST() == nil {
		return nil
	}

	pureShape := true
	visits := 0

	xpath.WalkExpr(sequence.Select.AST(), func(expr xpath.Expr) bool {
		visits++
		if !pureShape || visits > maxScalarMemoASTNodes {
			pureShape = false
			return false
		}

		switch v := expr.(type) {
		case xpath.LiteralExpr, xpath.UnaryExpr, xpath.BinaryExpr, xpath.IfExpr, xpath.RangeExpr, xpath.FunctionCall:
			return pureShape
		case xpath.VariableExpr:
			pureShape = pureShape && v.Prefix == "" && v.Name == fn.Params[0].Name
		default:
			pureShape = false
		}

		return pureShape
	})

	if !pureShape {
		return nil
	}

	plan := &scalarMemoPlan{}

	for _, call := range sequence.Select.StaticReferences(nil).FunctionNames {
		if call.URI == xpath.NSFn {
			if !pureScalarBuiltin(call.Name, call.Arity) {
				return nil
			}

			continue
		}

		plan.dependencies = append(plan.dependencies, funcKey{
			Name: xpath.QualifiedName{URI: call.URI, Name: call.Name}, Arity: call.Arity,
		})
	}

	return plan
}

func scalarMemoDeclaration(name string) bool {
	// Declaration-bound builtin atomic tests retain a namespace-qualified name.
	const schema = lexicon.EQNamePrefix + lexicon.NamespaceXSD + "}"
	switch name {
	case schema + "integer", schema + "boolean", schema + "string":
		return true
	}

	return false
}

func pureScalarBuiltin(name string, arity int) bool {
	switch name {
	case fnNameStringLength:
		return arity == 1
	case "substring":
		return arity == 2 || arity == 3
	case "substring-before", fnNameSubstringAfter, "codepoint-equal":
		return arity == 2
	}

	return false
}

func (ec *execContext) allowsScalarMemo(fn *xslFunction) bool {
	if allowed, found := ec.scalarMemoAllowed[fn]; found {
		return allowed
	}

	allowed := ec.checkScalarMemoDependencies(fn)
	if ec.scalarMemoAllowed == nil {
		ec.scalarMemoAllowed = make(map[*xslFunction]bool)
	}

	ec.scalarMemoAllowed[fn] = allowed

	return allowed
}

func (ec *execContext) checkScalarMemoDependencies(fn *xslFunction) bool {
	work := []*xslFunction{fn}
	visited := make(map[*xslFunction]bool)

	for len(work) != 0 {
		safe := work[len(work)-1]
		work = work[:len(work)-1]

		if visited[safe] {
			continue
		}

		if len(visited) >= maxScalarMemoFunctions || safe == nil || safe.scalarMemo == nil {
			return false
		}

		visited[safe] = true
		for _, dependency := range safe.scalarMemo.dependencies {
			work = append(work, ec.stylesheet.functions[dependency])
		}
	}

	return true
}

func (ec *execContext) scalarMemoKey(ctx context.Context, fn *xslFunction, args []xdm.Sequence) (scalarMemoKey, bool) {
	if fn.scalarMemo == nil || ec.stylesheet.isPackage || len(args) != 1 || xdm.SequenceLen(args[0]) != 1 || len(xpath.FunctionsFromContext(ctx)) != 0 {
		return scalarMemoKey{}, false
	}

	if ec.stylesheet.functions[funcKey{Name: fn.Name, Arity: len(fn.Params)}] != fn || !ec.allowsScalarMemo(fn) {
		return scalarMemoKey{}, false
	}

	argument, ok := args[0].Get(0).(xdm.AtomicValue)
	if !ok {
		return scalarMemoKey{}, false
	}

	switch argument.TypeName {
	case xdm.TypeInteger:
		n, ok := argument.Int64Val()
		return scalarMemoKey{function: fn, number: n}, ok
	case xdm.TypeString:
		str := argument.StringVal()
		return scalarMemoKey{function: fn, value: str, text: true}, len(str) <= maxScalarMemoString
	}

	return scalarMemoKey{}, false
}

func (ec *execContext) rememberScalarResult(ctx context.Context, key scalarMemoKey, result xdm.Sequence) {
	if len(ec.scalarFunctionResults) >= min(maxScalarMemoEntries, xpath.NodeLimit(ctx, maxScalarMemoEntries)) ||
		xdm.SequenceLen(result) != 1 {
		return
	}

	atomic, ok := result.Get(0).(xdm.AtomicValue)
	if !ok {
		return
	}

	var value string

	switch atomic.TypeName {
	case xdm.TypeString:
		value = atomic.StringVal()
		if len(value) > maxScalarMemoString {
			return
		}

	case xdm.TypeInteger:
		value, ok := atomic.Int64Val()
		if !ok {
			return
		}

		atomic.Value = value
	case xdm.TypeBoolean:
	default:
		return
	}

	if atomic.TypeName == xdm.TypeString {
		atomic.Value = strings.Clone(value)
	}

	key.value = strings.Clone(key.value)

	if ec.scalarFunctionResults == nil {
		ec.scalarFunctionResults = make(map[scalarMemoKey]xdm.AtomicValue)
	}

	ec.scalarFunctionResults[key] = atomic
}
