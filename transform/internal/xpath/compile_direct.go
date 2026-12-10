// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xpath

import (
	"fmt"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform/internal/xdm"
)

// Direct-path parsing preallocates these numbers of steps/predicates as hints,
// not acceptance limits. A negative predicate position means no concrete lexer
// was available to record a rewind point.
const (
	directPathStepCapacity    = 4
	directPredicateCapacity   = 2
	noDirectPredicatePosition = -1
)

func compileFromLexer(l *lexer) (*vmProgram, prefixValidationPlan, error) {
	if program, prefixPlan, ok, err := tryCompileDirectFromLexer(l); ok || err != nil {
		return program, prefixPlan, err
	}

	l.idx = 0

	ast, err := parseWithLexer(l)
	if err != nil {
		return nil, prefixValidationPlan{}, err
	}

	return compileOwnedVMProgram(ast)
}

func parseWithLexer(l *lexer) (Expr, error) {
	p := &parseOptions{lexer: l, version: l.version}

	e, err := p.parseExpression()
	if err != nil {
		return nil, err
	}

	if tok := p.lexer.Peek(); tok.Type != TokenEOF {
		return nil, fmt.Errorf("%w: %s after expression", ErrUnexpectedToken, tok)
	}

	return e, nil
}

func tryCompileDirectFromLexer(l *lexer) (*vmProgram, prefixValidationPlan, bool, error) {
	p := &parseOptions{lexer: l, version: l.version}

	expr, ok, err := p.tryParseDirectExpr()
	if err != nil || !ok {
		return nil, prefixValidationPlan{}, ok, err
	}

	if tok := l.Peek(); tok.Type != TokenEOF {
		return nil, prefixValidationPlan{}, false, nil
	}

	program, prefixPlan, err := compileOwnedVMProgram(expr)
	if err != nil {
		return nil, prefixValidationPlan{}, false, err
	}

	return program, prefixPlan, true, nil
}

func (p *parseOptions) tryParseDirectExpr() (Expr, bool, error) {
	if l, ok := p.lexer.(*lexer); ok {
		start := l.idx

		expr, ok, err := p.tryParseDirectLocationPath()
		if ok || err != nil {
			return expr, ok, err
		}

		l.idx = start

		expr, ok, err = p.tryParseDirectFunctionCall()
		if ok || err != nil {
			return expr, ok, err
		}

		l.idx = start
	}

	return nil, false, nil
}

func (p *parseOptions) tryParseDirectFunctionCall() (Expr, bool, error) {
	tok := p.lexer.Peek()
	if !isNameLikeToken(tok.Type) {
		return nil, false, nil
	}

	// Reserved kind test names (element, text, comment, etc.) are not function calls.
	if p.lexer.PeekAt(1).Type == TokenLParen {
		switch tok.Value {
		case lexicon.KindNode, lexicon.KindText, lexicon.KindComment, lexicon.KindPI,
			lexicon.KindElement, lexicon.KindAttribute, lexicon.KindDocumentNode, lexicon.KindSchemaElement,
			lexicon.KindSchemaAttribute, lexicon.KindNamespaceNode, lexicon.KindItem, nameEmptySequence:
			return nil, false, nil
		}
	}

	p.lexer.Next()

	prefix := ""
	name := tok.Value

	if p.joinedQNameAt(0) {
		p.lexer.Next()

		localTok := p.lexer.Peek()
		if !isNameLikeToken(localTok.Type) || localTok.SpaceBefore {
			return nil, false, nil
		}

		p.lexer.Next()

		prefix = name
		name = localTok.Value
	}

	if p.lexer.Peek().Type != TokenLParen {
		return nil, false, nil
	}

	p.lexer.Next()

	if p.lexer.Peek().Type == TokenRParen {
		p.lexer.Next()
		return FunctionCall{Prefix: prefix, Name: name}, true, nil
	}

	arg, ok, err := p.tryParseDirectLocationPath()
	if err != nil || !ok {
		return nil, ok, err
	}

	if p.lexer.Peek().Type != TokenRParen {
		return nil, false, nil
	}

	p.lexer.Next()

	return FunctionCall{Prefix: prefix, Name: name, Args: []Expr{arg}}, true, nil
}

func (p *parseOptions) tryParseDirectLocationPath() (Expr, bool, error) {
	tok := p.lexer.Peek()

	// Standalone "." is ContextItemExpr, not a location path.
	if tok.Type == TokenDot {
		next := p.lexer.PeekAt(1).Type
		if next != TokenSlash && next != TokenSlashSlash && next != TokenLBracket {
			p.lexer.Next()
			return ContextItemExpr{}, true, nil
		}
	}

	absolute := false
	steps := make([]vmLocationStep, 0, directPathStepCapacity)

	switch tok.Type {
	case TokenSlash:
		absolute = true

		p.lexer.Next()
	case TokenSlashSlash:
		absolute = true

		p.lexer.Next()

		steps = append(steps, vmLocationStep{
			Axis:     AxisDescendantOrSelf,
			NodeTest: xdm.TypeTest{Kind: xdm.NodeKindNode},
		})
		// "//" requires a following step; standalone "//" is a syntax error.
		if !looksLikeDirectStepStart(p.lexer.Peek()) {
			return nil, false, nil
		}
	default:
		if !looksLikeDirectStepStart(tok) {
			return nil, false, nil
		}
	}

	if !looksLikeDirectStepStart(p.lexer.Peek()) {
		if absolute {
			return vmLocationPathExpr{Absolute: true, Steps: steps}, true, nil
		}

		return nil, false, nil
	}

	step, ok, err := p.tryParseDirectStep()
	if err != nil || !ok {
		return nil, ok, err
	}

	steps = append(steps, step)

	for {
		switch p.lexer.Peek().Type {
		case TokenSlash:
			p.lexer.Next()

			step, ok, err := p.tryParseDirectStep()
			if err != nil || !ok {
				return nil, ok, err
			}

			steps = append(steps, step)
		case TokenSlashSlash:
			p.lexer.Next()

			step, ok, err := p.tryParseDirectStep()
			if err != nil || !ok {
				return nil, ok, err
			}

			steps = append(steps, vmLocationStep{
				Axis:     AxisDescendantOrSelf,
				NodeTest: xdm.TypeTest{Kind: xdm.NodeKindNode},
			})
			steps = append(steps, step)
		default:
			return vmLocationPathExpr{Absolute: absolute, Steps: steps}, true, nil
		}
	}
}

func (p *parseOptions) tryParseDirectStep() (vmLocationStep, bool, error) {
	tok := p.lexer.Peek()

	switch tok.Type {
	case TokenDot:
		p.lexer.Next()
		return vmLocationStep{Axis: AxisSelf, NodeTest: xdm.TypeTest{Kind: xdm.NodeKindNode}}, true, nil
	case TokenDotDot:
		p.lexer.Next()
		return vmLocationStep{Axis: AxisParent, NodeTest: xdm.TypeTest{Kind: xdm.NodeKindNode}}, true, nil
	}

	axis := AxisChild
	axisSpecified := false

	if tok.Type == TokenAt {
		axis = AxisAttribute
		axisSpecified = true

		p.lexer.Next()
	}

	if axis == AxisChild && isNameLikeToken(tok.Type) {
		if p.lexer.PeekAt(1).Type == TokenColonColon {
			a, ok := xdm.AxisFromName(tok.Value)
			if !ok {
				return vmLocationStep{}, false, fmt.Errorf("%w: %q", ErrUnknownAxis, tok.Value)
			}

			axis = a
			axisSpecified = true

			p.lexer.Next()
			p.lexer.Next()
		}
	}

	nodeTest, ok, err := p.tryParseDirectNodeTest(axis)
	if err != nil || !ok {
		return vmLocationStep{}, ok, err
	}

	predicates, err := p.parseDirectPredicates()
	if err != nil {
		return vmLocationStep{}, true, err
	}

	return vmLocationStep{
		Axis:         axis,
		ExplicitAxis: axisSpecified,
		NodeTest:     nodeTest,
		Predicates:   predicates,
	}, true, nil
}

func (p *parseOptions) tryParseDirectNodeTest(axis AxisType) (xdm.NodeTest, bool, error) {
	tok := p.lexer.Peek()

	switch tok.Type {
	case TokenStar:
		if p.joinedQNameAt(1) {
			localTok := p.lexer.PeekAt(2)
			if !isNameLikeToken(localTok.Type) {
				return nil, false, nil
			}

			p.lexer.Next()
			p.lexer.Next()
			p.lexer.Next()

			return xdm.NameTest{Prefix: "*", Local: localTok.Value}, true, nil
		}

		p.lexer.Next()

		return xdm.NameTest{Local: "*"}, true, nil
	default:
		if !isNameLikeToken(tok.Type) {
			return nil, false, nil
		}
	}

	if tok.Value == lexicon.KindPI && p.lexer.PeekAt(1).Type == TokenLParen {
		p.lexer.Next()
		return p.parseKindTest(tok.Value)
	}

	if returned0, returned1, matchedBranch := tryParseDirectNodeTestType(p, &tok); matchedBranch {
		return returned0, returned1, nil
	}

	if strings.HasPrefix(tok.Value, lexicon.EQNamePrefix) {
		idx := strings.Index(tok.Value, "}")
		if idx < 0 {
			return nil, false, fmt.Errorf("%w: malformed URIQualifiedName %q", ErrUnexpectedToken, tok.Value)
		}

		uri := tok.Value[2:idx]
		local := tok.Value[idx+1:]

		if uri == lexicon.NamespaceXMLNS {
			return nil, false, &xdm.Error{Code: errCodeXPST0081, Message: "the xmlns namespace URI cannot be used in name tests"}
		}

		p.lexer.Next()

		return xdm.NameTest{URI: uri, Local: local, URIQualified: true}, true, nil
	}

	if p.joinedQNameAt(1) {
		next := p.lexer.PeekAt(2)
		if next.Type == TokenStar {
			p.lexer.Next()
			p.lexer.Next()
			p.lexer.Next()

			return xdm.NameTest{Prefix: tok.Value, Local: "*"}, true, nil
		}

		if !isNameLikeToken(next.Type) {
			return nil, false, nil
		}

		p.lexer.Next()
		p.lexer.Next()
		p.lexer.Next()

		return xdm.NameTest{Prefix: tok.Value, Local: next.Value}, true, nil
	}

	p.lexer.Next()

	if axis == AxisAttribute {
		return xdm.NameTest{Local: tok.Value}, true, nil
	}

	return xdm.NameTest{Local: tok.Value}, true, nil
}

func (p *parseOptions) parseDirectPredicates() ([]Expr, error) {
	var predicates []Expr
	if p.lexer.Peek().Type == TokenLBracket {
		predicates = make([]Expr, 0, directPredicateCapacity)
	}

	for p.lexer.Peek().Type == TokenLBracket {
		p.lexer.Next()

		predStart := noDirectPredicatePosition
		if l, ok := p.lexer.(*lexer); ok {
			predStart = l.idx
		}

		pred, ok, err := p.tryParseDirectPredicateExpr()
		if err != nil {
			return nil, err
		}

		if !ok || p.lexer.Peek().Type != TokenRBracket {
			if predStart >= 0 {
				p.lexer.(*lexer).idx = predStart //nolint:forcetypeassert // predStart is set only after the concrete lexer assertion succeeds.
			}

			pred, err = p.parseExpression()
			if err != nil {
				return nil, err
			}
		}

		if p.lexer.Peek().Type != TokenRBracket {
			return nil, fmt.Errorf("%w: ']' but got %s", ErrExpectedToken, p.lexer.Peek())
		}

		p.lexer.Next()

		predicates = append(predicates, pred)
	}

	return predicates, nil
}

func (p *parseOptions) tryParseDirectPredicateExpr() (Expr, bool, error) {
	l, ok := p.lexer.(*lexer)
	if !ok {
		return nil, false, nil
	}

	start := l.idx

	left, ok, err := p.tryParseDirectPredicateOperand()
	if err != nil || !ok {
		l.idx = start
		return nil, ok, err
	}

	op := p.lexer.Peek().Type
	if !isDirectPredicateOp(op) {
		return left, true, nil
	}

	p.lexer.Next()

	right, ok, err := p.tryParseDirectPredicateOperand()
	if err != nil || !ok {
		l.idx = start
		return nil, ok, err
	}

	return BinaryExpr{Op: op, Left: left, Right: right}, true, nil
}

func (p *parseOptions) tryParseDirectPredicateOperand() (Expr, bool, error) {
	tok := p.lexer.Peek()
	switch tok.Type {
	case TokenString:
		p.lexer.Next()
		return LiteralExpr{Value: tok.Value}, true, nil
	case TokenNumber:
		p.lexer.Next()

		n, err := parseNumberLiteral(tok.Value)
		if err != nil {
			return nil, false, err
		}

		return n, true, nil
	case TokenVariableRef:
		p.lexer.Next()
		return variableExprFromToken(tok.Value), true, nil
	}

	return p.tryParseDirectLocationPath()
}

func looksLikeDirectStepStart(tok Token) bool {
	switch tok.Type {
	case TokenDot, TokenDotDot, TokenAt, TokenStar:
		return true
	default:
		return isNameLikeToken(tok.Type)
	}
}

func tryParseDirectNodeTestType(p *parseOptions, tok *Token) (returned0 xdm.NodeTest, returned1 bool, matchedBranch bool) {
	if p.lexer.PeekAt(1).Type == TokenLParen {
		// Node kind tests: node(), text(), comment(), processing-instruction(), etc.
		switch tok.Value {
		case lexicon.KindNode:
			p.lexer.Next() // name
			p.lexer.Next() // (

			if p.lexer.Peek().Type != TokenRParen {
				return nil, false, true
			}

			p.lexer.Next() // )

			return xdm.TypeTest{Kind: xdm.NodeKindNode}, true, true
		case lexicon.KindText:
			p.lexer.Next()
			p.lexer.Next()

			if p.lexer.Peek().Type != TokenRParen {
				return nil, false, true
			}

			p.lexer.Next()

			return xdm.TypeTest{Kind: xdm.NodeKindText}, true, true
		case lexicon.KindComment:
			p.lexer.Next()
			p.lexer.Next()

			if p.lexer.Peek().Type != TokenRParen {
				return nil, false, true
			}

			p.lexer.Next()

			return xdm.TypeTest{Kind: xdm.NodeKindComment}, true, true
		}

		return nil, false, true
	}

	return returned0, returned1, matchedBranch
}

func isDirectPredicateOp(t TokenType) bool {
	return isGeneralComp(t) || isValueComp(t)
}
