// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xpath

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/transform/internal/xdm"
)

// IETF field widths count ASCII decimal digits; the end-of-day hour and minute maximum are shared by actual clock/timezone helpers.
const (
	ietfMinimumComponentDigits = 1
	ietfFixedClockDigits       = 2
	ietfEndOfDayHour           = 24
	ietfMaximumMinute          = 59
)

// Fixed-offset locations deliberately carry numeric offsets without retaining input abbreviations.
const ietfFixedTimezoneName = ""

func lookupParseIETFDate(name string) (*builtinFunc, bool) {
	if name == fnNameParseIETFDate {
		return &builtinFunc{name: name, min: builtinArityOne, max: builtinArityOne, fn: fnParseIETFDate}, true
	}

	return nil, false
}

func fnParseIETFDate(ctx context.Context, args []xdm.Sequence) (xdm.Sequence, error) {
	const errCodeFORG0010 = "FORG0010"

	// xs:string? value: an atomized-empty argument (empty array / nilled node)
	// returns the empty sequence, like a syntactically empty one.
	s, empty, err := coerceAtomizedString(ctx, args[0])
	if err != nil {
		return nil, err
	}

	if empty {
		return nil, nil
	}

	t, err := parseIETFDate(s)
	if err != nil {
		return nil, &xdm.Error{
			Code:    errCodeFORG0010,
			Message: fmt.Sprintf("fn:parse-ietf-date: invalid date string: %s", err),
		}
	}

	return xdm.SingleAtomic(xdm.AtomicValue{TypeName: xdm.TypeDateTime, Value: t}), nil
}

// parseIETFDate parses an IETF date string (RFC 2822, RFC 850, asctime, and
// variations) into a time.Time value. This implements the XPath 3.1
// fn:parse-ietf-date function.
//
// Accepted formats (per XPath Functions and Operators 3.1 section 9.9.1):
//   - RFC 2822: "Wed, 06 Jun 1994 07:29:35 GMT"
//   - RFC 850:  "Sunday, 06-Nov-94 08:49:37 GMT"
//   - asctime:  "Wed Jun 06 11:54:45 EST 2013"
//   - Various with optional day-of-week, flexible separators
func parseIETFDate(s string) (time.Time, error) {
	s = strings.Trim(s, lexicon.XMLWhitespace)
	if s == "" {
		return time.Time{}, errors.New("empty date string")
	}

	p := &ietfDateParser{input: s, pos: 0}

	return p.parse()
}

type ietfDateParser struct {
	input string
	pos   int
}

func (p *ietfDateParser) parse() (time.Time, error) {
	p.skipWS()

	// Try to detect format by looking for comma (RFC 2822 style) or month first (asctime)
	// Optional day-of-week prefix
	saved := p.pos
	if p.tryDayOfWeek() {
		if p.pos < len(p.input) && p.input[p.pos] == ',' {
			p.pos++
		}

		if p.pos >= len(p.input) || !xmlchar.IsSpace(rune(p.input[p.pos])) {
			return time.Time{}, errors.New("expected whitespace after day name")
		}

		p.skipWS()
	} else {
		p.pos = saved
	}

	// Determine if this is asctime format (month first) or RFC format (day first)
	if p.peekMonth() {
		return p.parseAsctime()
	}

	return p.parseRFC()
}

// parseRFC parses: day [-] month [-] year time [timezone].
func (p *ietfDateParser) parseRFC() (time.Time, error) {
	day, err := p.readIntN(ietfMinimumComponentDigits)
	if err != nil {
		return time.Time{}, fmt.Errorf("expected day (1-2 digits): %w", err)
	}

	if !p.hasSep() {
		return time.Time{}, errors.New("expected separator after day")
	}

	p.skipSep()

	monthStr, err := p.readAlpha()
	if err != nil {
		return time.Time{}, fmt.Errorf("expected month: %w", err)
	}

	month, err := parseMonth(monthStr)
	if err != nil {
		return time.Time{}, err
	}

	if !p.hasSep() {
		return time.Time{}, errors.New("expected separator after month")
	}

	p.skipSep()

	year, err := p.readYear()
	if err != nil {
		return time.Time{}, err
	}

	if !p.skipWS() {
		return time.Time{}, errors.New("expected whitespace after year")
	}

	hour, minute, sec, ns, err := p.parseTime()
	if err != nil {
		return time.Time{}, err
	}

	// Timezone may be immediately adjacent to time (no space)
	loc, err := p.parseTZ()
	if err != nil {
		return time.Time{}, err
	}

	return p.finishDate(year, month, day, hour, minute, sec, ns, loc)
}

// parseAsctime parses: month day time [timezone] year
// Also handles: month[-]day time year.
func (p *ietfDateParser) parseAsctime() (time.Time, error) {
	monthStr, err := p.readAlpha()
	if err != nil {
		return time.Time{}, fmt.Errorf("expected month: %w", err)
	}

	month, err := parseMonth(monthStr)
	if err != nil {
		return time.Time{}, err
	}
	// Require at least one separator between month and day
	if !p.hasSep() {
		return time.Time{}, errors.New("expected separator after month")
	}

	p.skipSep()

	day, err := p.readIntN(ietfMinimumComponentDigits)
	if err != nil {
		return time.Time{}, fmt.Errorf("expected day (1-2 digits): %w", err)
	}

	if !p.skipWS() {
		return time.Time{}, errors.New("expected whitespace after day")
	}

	hour, minute, sec, ns, err := p.parseTime()
	if err != nil {
		return time.Time{}, err
	}

	separated := p.skipWS()

	loc := time.UTC
	if p.peekTZ() {
		loc, err = p.parseTZ()
		if err != nil {
			return time.Time{}, err
		}

		separated = p.skipWS()
	}

	if !separated {
		return time.Time{}, errors.New("expected whitespace before year")
	}

	year, err := p.readYear()
	if err != nil {
		return time.Time{}, fmt.Errorf("expected year: %w", err)
	}

	return p.finishDate(year, month, day, hour, minute, sec, ns, loc)
}

func (p *ietfDateParser) finishDate(year, month, day, hour, minute, sec, ns int, loc *time.Location) (time.Time, error) {
	const ietfMidnightHour = 0 // 24:00 normalizes to midnight on the next civil day

	p.skipWS()

	if p.pos < len(p.input) {
		return time.Time{}, fmt.Errorf("unexpected trailing content: %q", p.input[p.pos:])
	}

	if err := validateIETFDate(year, month, day, hour, minute, sec); err != nil {
		return time.Time{}, err
	}

	if hour == ietfEndOfDayHour {
		hour = ietfMidnightHour
		// advance to next day
		t := time.Date(year, time.Month(month), day+1, hour, minute, sec, ns, loc)

		return t, nil
	}

	t := time.Date(year, time.Month(month), day, hour, minute, sec, ns, loc)

	return t, nil
}

func (p *ietfDateParser) parseTime() (hour, minute, sec, ns int, err error) {
	hour, err = p.readIntN(ietfMinimumComponentDigits)
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("expected hour (1-2 digits): %w", err)
	}

	if p.pos >= len(p.input) || p.input[p.pos] != ':' {
		return 0, 0, 0, 0, errors.New("expected ':' after hour")
	}

	p.pos++ // skip ':'

	minute, err = p.readIntN(ietfFixedClockDigits)
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("expected minute (exactly 2 digits): %w", err)
	}

	// Seconds are optional
	if p.pos < len(p.input) && p.input[p.pos] == ':' {
		p.pos++ // skip ':'

		sec, err = p.readIntN(ietfFixedClockDigits)
		if err != nil {
			return 0, 0, 0, 0, fmt.Errorf("expected second (exactly 2 digits): %w", err)
		}
		// Fractional seconds
		if p.pos < len(p.input) && p.input[p.pos] == '.' {
			p.pos++ // skip '.'

			ns, err = p.parseSecondFraction(hour)
			if err != nil {
				return 0, 0, 0, 0, err
			}
		}
	}

	return hour, minute, sec, ns, nil
}

func (p *ietfDateParser) parseSecondFraction(hour int) (int, error) {
	const nanosecondDigits = 9

	start := p.pos

	var ns int

	for p.pos < len(p.input) && p.input[p.pos] >= '0' && p.input[p.pos] <= '9' {
		digit := int(p.input[p.pos] - '0')
		if hour == ietfEndOfDayHour && digit != 0 {
			return 0, errors.New("end of day requires zero fractional seconds")
		}

		// Truncate to time.Time precision without rounding into the next second.
		if p.pos-start < nanosecondDigits {
			ns = ns*numericDecimalRadix + digit
		}

		p.pos++
	}

	if p.pos == start {
		return 0, errors.New("expected digits after decimal point")
	}

	for digits := p.pos - start; digits < nanosecondDigits; digits++ {
		ns *= numericDecimalRadix
	}

	return ns, nil
}

func (p *ietfDateParser) parseTZ() (*time.Location, error) {
	p.skipWS()

	if p.pos >= len(p.input) {
		return time.UTC, nil
	}

	// Check for +/- offset: +0500, -0530, +05:00, +05, -05, -05:
	if p.input[p.pos] == '+' || p.input[p.pos] == '-' {
		return p.parseNumericTimezone()
	}

	return p.parseNamedTimezone()
}

// skipComment consumes an optional timezone-name suffix after a numeric offset.
// Only names from the XPath grammar, such as "(EST)", are accepted.
func (p *ietfDateParser) skipComment() error {
	beforeSpace := p.pos
	p.skipWS()

	if p.pos >= len(p.input) || p.input[p.pos] != '(' {
		p.pos = beforeSpace // The enclosing production may require this separator.
	} else {
		start := p.pos
		depth := 1
		p.pos++

		contentStart := p.pos
		for p.pos < len(p.input) && depth > 0 {
			switch p.input[p.pos] {
			case '(':
				depth++
			case ')':
				depth--
			}

			p.pos++
		}

		if depth != 0 {
			return fmt.Errorf("unclosed comment at position %d", start)
		}
		// The suffix is a timezone name, not arbitrary comment text.
		content := strings.Trim(p.input[contentStart:p.pos-1], lexicon.XMLWhitespace)
		if _, ok := lookupIETFTimezone(strings.ToUpper(content)); !ok {
			return errors.New("invalid timezone-name suffix")
		}
	}

	return nil
}

func (p *ietfDateParser) tryDayOfWeek() bool {
	saved := p.pos

	s, err := p.readAlpha()
	if err != nil {
		p.pos = saved
		return false
	}

	ok := dayOfWeekNames(strings.ToLower(s))
	if !ok {
		p.pos = saved
		return false
	}

	return true
}

func (p *ietfDateParser) peekMonth() bool {
	saved := p.pos
	s, err := p.readAlpha()
	p.pos = saved

	if err != nil {
		return false
	}

	_, ok := lookupMonthNumber(strings.ToLower(s))

	return ok
}

func (p *ietfDateParser) peekAlpha() bool {
	return p.pos < len(p.input) && unicode.IsLetter(rune(p.input[p.pos]))
}

// peekTZ checks if the next token looks like a timezone (+/- offset or alpha tz name).
func (p *ietfDateParser) peekTZ() bool {
	if p.pos >= len(p.input) {
		return false
	}

	if p.input[p.pos] == '+' || p.input[p.pos] == '-' {
		return true
	}

	if p.peekAlpha() {
		saved := p.pos
		name, err := p.readAlpha()
		p.pos = saved

		if err != nil {
			return false
		}

		_, ok := lookupIETFTimezone(strings.ToUpper(name))

		return ok
	}

	return false
}

// readIntN reads an integer of at least minDigits and at most 2 digits.
func (p *ietfDateParser) readIntN(minDigits int) (int, error) {
	const maxDigits = 2

	start := p.pos
	for p.pos < len(p.input) && p.input[p.pos] >= '0' && p.input[p.pos] <= '9' {
		p.pos++
	}

	n := p.pos - start
	if n < minDigits || n > maxDigits {
		return 0, fmt.Errorf("expected %d-%d digits at position %d, got %d", minDigits, maxDigits, start, n)
	}

	return strconv.Atoi(p.input[start:p.pos])
}

func (p *ietfDateParser) readAlpha() (string, error) {
	start := p.pos
	for p.pos < len(p.input) && unicode.IsLetter(rune(p.input[p.pos])) {
		p.pos++
	}

	if p.pos == start {
		return "", fmt.Errorf("expected alphabetic at position %d", p.pos)
	}

	return p.input[start:p.pos], nil
}

func (p *ietfDateParser) skipWS() bool {
	start := p.pos
	for p.pos < len(p.input) && xmlchar.IsSpace(rune(p.input[p.pos])) {
		p.pos++
	}

	return p.pos != start
}

func (p *ietfDateParser) hasSep() bool {
	return p.pos < len(p.input) && (xmlchar.IsSpace(rune(p.input[p.pos])) || p.input[p.pos] == '-')
}

// skipSep consumes XML whitespace or one hyphen with optional surrounding whitespace.
func (p *ietfDateParser) skipSep() {
	p.skipWS()

	if p.pos < len(p.input) && p.input[p.pos] == '-' {
		p.pos++
		p.skipWS()
	}
}

// readYear applies the century adjustment only to a two-digit year.
func (p *ietfDateParser) readYear() (int, error) {
	// Only a two-digit lexical year receives the fixed century adjustment.
	const (
		ietfShortYearDigits  = 2
		ietfFullYearDigits   = 4
		ietfShortYearCentury = 1900
	)

	start := p.pos
	for p.pos < len(p.input) && p.input[p.pos] >= '0' && p.input[p.pos] <= '9' {
		p.pos++
	}

	n := p.pos - start
	if n == 0 {
		return 0, fmt.Errorf("expected year at position %d", start)
	}

	if n != ietfShortYearDigits && n != ietfFullYearDigits {
		return 0, errors.New("year must have 2 or 4 digits")
	}

	year, err := strconv.Atoi(p.input[start:p.pos])
	if err != nil {
		return 0, err
	}

	if n == ietfShortYearDigits {
		year += ietfShortYearCentury
	}

	return year, nil
}

func (p *ietfDateParser) parseNamedTimezone() (*time.Location, error) {
	if !p.peekAlpha() {
		return time.UTC, nil
	}

	saved := p.pos
	name, _ := p.readAlpha()

	nameUpper := strings.ToUpper(name)
	if offset, ok := lookupIETFTimezone(nameUpper); ok {
		// Named TZ must not be immediately followed by digits (e.g., "GMT2014")
		if p.pos < len(p.input) && p.input[p.pos] >= '0' && p.input[p.pos] <= '9' {
			p.pos = saved
			return nil, errors.New("timezone name followed by digits without separator")
		}

		return time.FixedZone(ietfFixedTimezoneName, offset), nil
	}
	// Unknown timezone name — reject
	p.pos = saved

	return nil, fmt.Errorf("unknown timezone: %q", name)
}

func (p *ietfDateParser) parseNumericTimezone() (*time.Location, error) {
	// ASCII timezone field widths are byte counts. The hour ceiling is separate
	// from the minute-component range; 14 hours requires a zero minute field.
	const (
		ietfTimezoneHourMinDigits = 1
		ietfTimezoneHourMaxDigits = 2
		ietfTimezoneMinuteDigits  = 2
		ietfCompactHMMWidth       = 3
		ietfCompactHHMMWidth      = 4
		ietfMaximumTimezoneHours  = 14
	)

	sign := 1
	if p.input[p.pos] == '-' {
		sign = -1
	}

	p.pos++

	numStart := p.pos
	for p.pos < len(p.input) && (p.input[p.pos] >= '0' && p.input[p.pos] <= '9' || p.input[p.pos] == ':') {
		p.pos++
	}

	offsetStr := p.input[numStart:p.pos]

	var h, m int

	if hPart, mPart, ok := strings.Cut(offsetStr, ":"); ok {
		if len(hPart) < ietfTimezoneHourMinDigits || len(hPart) > ietfTimezoneHourMaxDigits {
			return nil, errors.New("invalid timezone offset hours")
		}

		h, _ = strconv.Atoi(hPart)

		if mPart != "" {
			minute, err := strconv.Atoi(mPart)
			if err != nil || len(mPart) != ietfTimezoneMinuteDigits {
				return nil, errors.New("timezone offset minutes must be 2 digits")
			}

			m = minute
		}
	} else {
		// Compact format without colon: H, HH, HMM, HHMM
		switch len(offsetStr) {
		case ietfTimezoneHourMinDigits, ietfTimezoneHourMaxDigits:
			h, _ = strconv.Atoi(offsetStr)
		case ietfCompactHMMWidth:
			h, _ = strconv.Atoi(offsetStr[:ietfTimezoneHourMinDigits])
			m, _ = strconv.Atoi(offsetStr[ietfTimezoneHourMinDigits:ietfCompactHMMWidth])
		case ietfCompactHHMMWidth:
			h, _ = strconv.Atoi(offsetStr[:ietfTimezoneHourMaxDigits])
			m, _ = strconv.Atoi(offsetStr[ietfTimezoneHourMaxDigits:ietfCompactHHMMWidth])
		default:
			return nil, fmt.Errorf("invalid timezone offset: %q", offsetStr)
		}
	}

	if h > ietfMaximumTimezoneHours || (h == ietfMaximumTimezoneHours && m > 0) {
		return nil, fmt.Errorf("timezone offset hours out of range: %d", h)
	}

	if m > ietfMaximumMinute {
		return nil, fmt.Errorf("timezone offset minutes out of range: %d", m)
	}

	offset := sign * (h*calendarSecondsPerHour + m*calendarSecondsPerMinute)
	// A numeric offset may have an optional timezone-name suffix.
	if err := p.skipComment(); err != nil {
		return nil, err
	}

	return time.FixedZone(ietfFixedTimezoneName, offset), nil
}

func dayOfWeekNames(key string) bool {
	switch key {
	case "mon", "monday", "tue", "tuesday", "wed", "wednesday", "thu", "thursday", "fri", "friday", "sat", "saturday", "sun", "sunday":
		return true
	}

	return false
}

func parseMonth(s string) (int, error) {
	const ietfMonthAbbreviationBytes = 3 // grammar uses ASCII three-letter month names

	if len(s) != ietfMonthAbbreviationBytes {
		return 0, fmt.Errorf("month abbreviation must be exactly 3 letters: %q", s)
	}

	m, ok := lookupMonthNumber(strings.ToLower(s))
	if !ok {
		return 0, fmt.Errorf("unknown month: %q", s)
	}

	return m, nil
}

func validateIETFDate(year, month, day, hour, minute, sec int) error {
	const ietfMinimumCalendarDay = 1

	if month < int(time.January) || month > int(time.December) {
		return fmt.Errorf("month %d out of range", month)
	}

	if day < ietfMinimumCalendarDay {
		return fmt.Errorf("day %d out of range", day)
	}

	maxDay := daysInMonth(year, month)
	if day > maxDay {
		return fmt.Errorf("day %d out of range for month %d", day, month)
	}

	if hour > ietfEndOfDayHour || (hour == ietfEndOfDayHour && (minute != 0 || sec != 0)) {
		return fmt.Errorf("hour %d out of range", hour)
	}

	if minute < 0 || minute > ietfMaximumMinute {
		return fmt.Errorf("minute %d out of range", minute)
	}

	if sec < 0 || sec >= calendarSecondsPerMinute { // xs:dateTime cannot represent leap seconds.
		return fmt.Errorf("second %d out of range", sec)
	}

	return nil
}

func daysInMonth(year, month int) int {
	// Gregorian month lengths are calendar-day counts, not elapsed durations.
	const (
		ietfLongMonthDays      = 31
		ietfShortMonthDays     = 30
		ietfLeapFebruaryDays   = 29
		ietfCommonFebruaryDays = 28
	)

	switch month {
	case int(time.January), int(time.March), int(time.May), int(time.July), int(time.August), int(time.October), int(time.December):
		return ietfLongMonthDays
	case int(time.April), int(time.June), int(time.September), int(time.November):
		return ietfShortMonthDays
	case int(time.February):
		if year%gregorianLeapInterval == 0 && (year%gregorianCenturyYears != 0 || year%gregorianCycleYears == 0) {
			return ietfLeapFebruaryDays
		}

		return ietfCommonFebruaryDays
	}

	return ietfLongMonthDays
}

func lookupMonthNumber(key string) (int, bool) {
	switch key {
	case "jan":
		return int(time.January), true
	case "feb":
		return int(time.February), true
	case "mar":
		return int(time.March), true
	case "apr":
		return int(time.April), true
	case "may":
		return int(time.May), true
	case "jun":
		return int(time.June), true
	case "jul":
		return int(time.July), true
	case "aug":
		return int(time.August), true
	case "sep":
		return int(time.September), true
	case "oct":
		return int(time.October), true
	case "nov":
		return int(time.November), true
	case "dec":
		return int(time.December), true
	}

	var zero int

	return zero, false
}

// lookupIETFTimezone maps the timezone names in the fn:parse-ietf-date grammar
// to UTC offsets in seconds.
func lookupIETFTimezone(key string) (int, bool) {
	switch key {
	case "UT", "UTC", "GMT":
		return 0, true
	case "EST", "CDT":
		return -5 * calendarSecondsPerHour, true
	case "EDT":
		return -4 * calendarSecondsPerHour, true
	case "CST", "MDT":
		return -6 * calendarSecondsPerHour, true
	case "MST", "PDT":
		return -7 * calendarSecondsPerHour, true
	case "PST":
		return -8 * calendarSecondsPerHour, true
	}

	var zero int

	return zero, false
}
