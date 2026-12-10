package guardrail

import (
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// PII entities. The numeric value doubles as the bit index in a guardrail's entity mask.
const (
	entPhone = iota
	entIDCard
	entBankCard
	entEmail
	entIPv4
	entPassport
	entCreditCode
	entPlate
	entAPIKey
	numEntities
)

var entityNames = [numEntities]string{
	"phone", "id_card", "bank_card", "email", "ipv4", "passport", "credit_code", "license_plate", "api_key",
}

// Chinese labels used in masks ("[已脱敏:护照号]") and block messages.
var entityLabels = [numEntities]string{
	"手机号", "身份证号", "银行卡号", "邮箱", "IP地址", "护照号", "统一社会信用代码", "车牌号", "密钥",
}

// entityRank breaks ties between overlapping matches of equal length: the more specific
// (stronger-validated) entity wins.
var entityRank = [numEntities]int{
	entAPIKey: 10, entIDCard: 9, entCreditCode: 8, entEmail: 7, entPhone: 6,
	entPassport: 5, entPlate: 5, entBankCard: 4, entIPv4: 3,
}

// defaultEntities applies when a pii guardrail lists none.
const defaultEntities = 1<<entPhone | 1<<entIDCard | 1<<entBankCard | 1<<entEmail

const digitEntities = 1<<entPhone | 1<<entIDCard | 1<<entBankCard | 1<<entIPv4

// span is one detection: byte offsets into the scanned text plus a type-specific id
// (pii: entity; keyword: word index; regex: pattern index).
type span struct {
	start, end int
	id         int
}

func isDigit(c byte) bool { return c-'0' <= 9 }
func isUpper(c byte) bool { return c-'A' <= 25 }
func isLower(c byte) bool { return c-'a' <= 25 }
func isAlnum(c byte) bool { return isDigit(c) || isUpper(c) || isLower(c) }

// scanPII appends every candidate match of the enabled entities to out (unsorted, possibly overlapping).
func scanPII(s string, ents uint16, out []span) []span {
	if ents&digitEntities != 0 {
		out = scanDigits(s, ents, out)
	}
	if ents&(1<<entEmail) != 0 {
		out = scanEmail(s, out)
	}
	if ents&(1<<entPassport) != 0 {
		out = scanPassport(s, out)
	}
	if ents&(1<<entCreditCode) != 0 {
		out = scanCreditCode(s, out)
	}
	if ents&(1<<entPlate) != 0 {
		out = scanPlate(s, out)
	}
	if ents&(1<<entAPIKey) != 0 {
		out = scanAPIKey(s, out)
	}
	return out
}

// resolveOverlaps sorts spans by position and drops overlapping ones deterministically: of two
// overlapping spans the longer wins; equal length → higher rank(id); still equal → the earlier one.
func resolveOverlaps(sp []span, rank func(id int) int) []span {
	if len(sp) < 2 {
		return sp
	}
	slices.SortFunc(sp, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		if a.end != b.end {
			return b.end - a.end
		}
		return rank(b.id) - rank(a.id)
	})
	out := sp[:1]
	for _, m := range sp[1:] {
		k := &out[len(out)-1]
		if m.start >= k.end {
			out = append(out, m)
			continue
		}
		ml, kl := m.end-m.start, k.end-k.start
		if ml > kl || (ml == kl && rank(m.id) > rank(k.id)) {
			// m.start >= k.start >= end of the span kept before k, so replacing k keeps out disjoint.
			*k = m
		}
	}
	return out
}

func piiRank(id int) int { return entityRank[id] }

// ---------------------------------------------------------------------------------------------
// Digit-run entities: phone, id_card, bank_card, ipv4. One pass over the text; work only happens
// at the first digit of each maximal run of ASCII digits.
// ---------------------------------------------------------------------------------------------

func scanDigits(s string, ents uint16, out []span) []span {
	n := len(s)
	for i := 0; i < n; i++ {
		if s[i]-'0' > 9 {
			continue
		}
		j := i + 1
		for j < n && s[j]-'0' <= 9 {
			j++
		}
		rl := j - i
		if ents&(1<<entIDCard) != 0 {
			switch {
			case rl == 18 && validID18(s[i:j]):
				out = append(out, span{i, j, entIDCard})
			case rl == 17 && j < n && (s[j] == 'X' || s[j] == 'x') && (j+1 == n || !isAlnum(s[j+1])) && validID18(s[i:j+1]):
				out = append(out, span{i, j + 1, entIDCard})
			case rl == 15 && validID15(s[i:j]):
				out = append(out, span{i, j, entIDCard})
			}
		}
		if ents&(1<<entPhone) != 0 && (rl == 11 || rl == 13 || rl == 2 || rl == 3) {
			if end, prefixed := matchPhone(s, i, rl); end > 0 {
				st := i
				if prefixed && i > 0 && s[i-1] == '+' {
					st--
				}
				out = append(out, span{st, end, entPhone})
			}
		}
		if ents&(1<<entBankCard) != 0 {
			if rl >= 16 && rl <= 19 {
				if validCard(s[i:j]) {
					out = append(out, span{i, j, entBankCard})
				}
			} else if rl == 4 && j < n && (s[j] == ' ' || s[j] == '-') {
				if end := matchGroupedCard(s, i); end > 0 {
					out = append(out, span{i, end, entBankCard})
				}
			}
		}
		if ents&(1<<entIPv4) != 0 && rl <= 3 && j < n && s[j] == '.' && (i == 0 || (s[i-1] != '.' && !isAlnum(s[i-1]))) {
			if end := matchIPv4(s, i); end > 0 {
				out = append(out, span{i, end, entIPv4})
			}
		}
		i = j - 1
	}
	return out
}

// digitRun returns the length of the run of ASCII digits starting at p.
func digitRun(s string, p int) int {
	q := p
	for q < len(s) && s[q]-'0' <= 9 {
		q++
	}
	return q - p
}

func mobilePrefix(s string, p int) bool { return s[p] == '1' && s[p+1] >= '3' && s[p+1] <= '9' }

// matchPhone matches a mainland mobile number at the digit run [i, i+rl):
//
//	13812345678 | 138 1234 5678 | 138-1234-5678          (national form)
//	8613812345678 | 86 13812345678 | 86-138-1234-5678    (country code; a preceding '+' is included by the caller)
//
// The number must not be part of a longer digit run. Returns the end offset (0 = no match) and
// whether the country code was present.
func matchPhone(s string, i, rl int) (end int, prefixed bool) {
	switch rl {
	case 11:
		if mobilePrefix(s, i) {
			return i + 11, false
		}
	case 13:
		if s[i] == '8' && s[i+1] == '6' && mobilePrefix(s, i+2) {
			return i + 13, true
		}
	case 2:
		if s[i] == '8' && s[i+1] == '6' && i+3 < len(s) && (s[i+2] == ' ' || s[i+2] == '-') {
			p := i + 3
			switch digitRun(s, p) {
			case 11:
				if mobilePrefix(s, p) {
					return p + 11, true
				}
			case 3:
				if e := matchGroupedPhone(s, p); e > 0 {
					return e, true
				}
			}
		}
	case 3:
		return matchGroupedPhone(s, i), false
	}
	return 0, false
}

// matchGroupedPhone matches "1xx<sep>xxxx<sep>xxxx" at p where <sep> is one space or one dash (the
// same both times), not followed by a further "<sep>digit" group or a digit.
func matchGroupedPhone(s string, p int) int {
	if p+13 > len(s) || !mobilePrefix(s, p) || !isDigit(s[p+2]) {
		return 0
	}
	sep := s[p+3]
	if (sep != ' ' && sep != '-') || s[p+8] != sep {
		return 0
	}
	for k := 4; k < 13; k++ {
		if k != 8 && !isDigit(s[p+k]) {
			return 0
		}
	}
	e := p + 13
	if e < len(s) && (isDigit(s[e]) || (s[e] == sep && e+1 < len(s) && isDigit(s[e+1]))) {
		return 0
	}
	return e
}

var idWeights = [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}

const idCheckChars = "10X98765432"

// validProvince reports whether the two digits at s[0:2] are a GB/T 2260 province-level code
// (incl. 71 台湾, 81 香港, 82 澳门, 83 used by 港澳台居民居住证).
func validProvince(a, b byte) bool {
	if !isDigit(a) || !isDigit(b) {
		return false
	}
	switch (a-'0')*10 + (b - '0') {
	case 11, 12, 13, 14, 15, 21, 22, 23, 31, 32, 33, 34, 35, 36, 37, 41, 42, 43, 44, 45, 46,
		50, 51, 52, 53, 54, 61, 62, 63, 64, 65, 71, 81, 82, 83:
		return true
	}
	return false
}

func validDate(y, m, d int) bool {
	if m < 1 || m > 12 || d < 1 {
		return false
	}
	dim := 31
	switch m {
	case 4, 6, 9, 11:
		dim = 30
	case 2:
		dim = 28
		if y%4 == 0 && (y%100 != 0 || y%400 == 0) {
			dim = 29
		}
	}
	return d <= dim
}

func atoi2(s string, p int) int { return int(s[p]-'0')*10 + int(s[p+1]-'0') }

// validID18 validates an 18-char resident ID: province code, birth date (1900..current year) and the
// ISO 7064 MOD 11-2 check character (X or x for 10).
func validID18(s string) bool {
	if !validProvince(s[0], s[1]) {
		return false
	}
	y := atoi2(s, 6)*100 + atoi2(s, 8)
	if y < 1900 || !validDate(y, atoi2(s, 10), atoi2(s, 12)) || y > time.Now().Year() {
		return false
	}
	sum := 0
	for k := 0; k < 17; k++ {
		sum += int(s[k]-'0') * idWeights[k]
	}
	c := s[17]
	if c == 'x' {
		c = 'X'
	}
	return idCheckChars[sum%11] == c
}

// validID15 validates a legacy 15-digit ID (no checksum exists): province code + valid 19YYMMDD date.
func validID15(s string) bool {
	return validProvince(s[0], s[1]) && validDate(1900+atoi2(s, 6), atoi2(s, 8), atoi2(s, 10))
}

// validCard validates a bank card number given as digits optionally interleaved with separators:
// 16–19 digits, plausible issuer prefix, not a single repeated digit, Luhn checksum.
//
// Issuer prefix: first digit 3/4/5/6/8/9 (JCB/Amex, Visa, MasterCard, UnionPay 62 & Discover, legacy
// domestic 8xxx/9xxx cards), or a 16-digit MasterCard 2-series (2221–2720). Leading 0/1/7 are rejected:
// that is what keeps 19-digit nanosecond timestamps and date-prefixed order numbers from matching.
func validCard(s string) bool {
	var first4, nd, sum int
	same := true
	var d0 byte
	// Luhn from the right: double every second digit.
	dbl := false
	for k := len(s) - 1; k >= 0; k-- {
		c := s[k]
		if !isDigit(c) {
			continue
		}
		if nd == 0 {
			d0 = c
		} else if c != d0 {
			same = false
		}
		nd++
		v := int(c - '0')
		if dbl {
			if v *= 2; v > 9 {
				v -= 9
			}
		}
		sum += v
		dbl = !dbl
	}
	if nd < 16 || nd > 19 || same || sum%10 != 0 {
		return false
	}
	cnt := 0
	for k := 0; k < len(s) && cnt < 4; k++ {
		if isDigit(s[k]) {
			first4 = first4*10 + int(s[k]-'0')
			cnt++
		}
	}
	switch first4 / 1000 {
	case 3, 4, 5, 6, 8, 9:
		return true
	case 2:
		return nd == 16 && first4 >= 2221 && first4 <= 2720
	}
	return false
}

// matchGroupedCard matches "dddd<sep>dddd<sep>dddd<sep>dddd[<sep>d{1,3}]" at p (the caller guarantees
// exactly 4 digits at p followed by a space or dash). The longest Luhn-valid form wins.
func matchGroupedCard(s string, p int) int {
	n := len(s)
	if p+19 > n {
		return 0
	}
	sep := s[p+4]
	for k := 5; k < 19; k++ {
		c := s[p+k]
		if k == 9 || k == 14 {
			if c != sep {
				return 0
			}
		} else if !isDigit(c) {
			return 0
		}
	}
	e := p + 19
	if e < n && isDigit(s[e]) {
		return 0 // fourth group longer than 4 digits
	}
	if e+1 < n && s[e] == sep {
		if k := digitRun(s, e+1); k >= 1 && k <= 3 && validCard(s[p:e+1+k]) {
			return e + 1 + k
		}
	}
	if validCard(s[p:e]) {
		return e
	}
	return 0
}

// matchIPv4 matches a dotted quad at p: four octets 0–255 without leading zeros, not followed by a
// digit or by ".digit" (so longer dotted sequences such as 1.2.3.4.5 do not match).
func matchIPv4(s string, p int) int {
	n := len(s)
	q := p
	for oct := 0; oct < 4; oct++ {
		if oct > 0 {
			if q >= n || s[q] != '.' {
				return 0
			}
			q++
		}
		k := digitRun(s, q)
		if k < 1 || k > 3 || (k > 1 && s[q] == '0') {
			return 0
		}
		v := 0
		for x := 0; x < k; x++ {
			v = v*10 + int(s[q+x]-'0')
		}
		if v > 255 {
			return 0
		}
		q += k
	}
	if q+1 < n && s[q] == '.' && isDigit(s[q+1]) {
		return 0
	}
	if q < n && (isUpper(s[q]) || isLower(s[q])) {
		return 0
	}
	return q
}

// ---------------------------------------------------------------------------------------------
// email
// ---------------------------------------------------------------------------------------------

func isEmailLocal(c byte) bool {
	return isAlnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

// scanEmail finds local@domain.tld: local part of [A-Za-z0-9._%+-] (at most 64 bytes, starting with
// an alphanumeric or '_'), domain labels of [A-Za-z0-9-] separated by single dots, alphabetic TLD of
// at least 2 letters.
func scanEmail(s string, out []span) []span {
	n := len(s)
	off := 0
	for off < n {
		k := strings.IndexByte(s[off:], '@')
		if k < 0 {
			break
		}
		at := off + k
		off = at + 1
		b := at
		for b > 0 && at-b < 64 && isEmailLocal(s[b-1]) {
			b--
		}
		for b < at && !isAlnum(s[b]) && s[b] != '_' {
			b++
		}
		if b == at {
			continue
		}
		e := at + 1
		for e < n && e-at <= 253 && (isAlnum(s[e]) || s[e] == '-' || s[e] == '.') {
			if s[e] == '.' && s[e-1] == '.' {
				break
			}
			e++
		}
		for e > at+1 && (s[e-1] == '.' || s[e-1] == '-') {
			e--
		}
		dom := s[at+1 : e]
		ld := strings.LastIndexByte(dom, '.')
		if ld <= 0 || !isAlnum(dom[0]) {
			continue
		}
		tld := dom[ld+1:]
		ok := len(tld) >= 2
		for x := 0; x < len(tld) && ok; x++ {
			ok = isUpper(tld[x]) || isLower(tld[x])
		}
		if !ok {
			continue
		}
		out = append(out, span{b, e, entEmail})
		off = e
	}
	return out
}

// ---------------------------------------------------------------------------------------------
// passport
// ---------------------------------------------------------------------------------------------

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// scanPassport matches PRC travel-document numbers (upper-case only, 9 characters, not adjacent to
// other ASCII letters/digits):
//
//	E/G + 8 digits          ordinary passports (G: pre-2012 booklets, E: e-passports)
//	E + letter + 7 digits   ordinary e-passports issued after the E-series ran out (letter excludes I, O)
//	D/S/P + 8 digits        diplomatic / service / public-affairs passports
//	DE/SE/PE + 7 digits     e-passport variants of the above
//	H/K + 8 digits, KJ/MA + 7 digits   Hong Kong / Macao SAR passports
func scanPassport(s string, out []span) []span {
	n := len(s)
	for i := 0; i+9 <= n; i++ {
		c := s[i]
		if c < 'D' || c > 'S' {
			continue
		}
		if (i > 0 && isAlnum(s[i-1])) || (i+9 < n && isAlnum(s[i+9])) {
			continue
		}
		ok := false
		if isDigit(s[i+1]) {
			switch c {
			case 'E', 'G', 'D', 'S', 'P', 'H', 'K':
				ok = allDigits(s[i+1 : i+9])
			}
		} else if d := s[i+1]; isUpper(d) && allDigits(s[i+2:i+9]) {
			switch c {
			case 'E':
				ok = d != 'I' && d != 'O'
			case 'D', 'S', 'P':
				ok = d == 'E'
			case 'K':
				ok = d == 'J'
			case 'M':
				ok = d == 'A'
			}
		}
		if ok {
			out = append(out, span{i, i + 9, entPassport})
			i += 8
		}
	}
	return out
}

// ---------------------------------------------------------------------------------------------
// credit_code (统一社会信用代码, GB 32100-2015)
// ---------------------------------------------------------------------------------------------

const creditAlphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"

var creditWeights = [17]int{1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28}

var creditValue = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(creditAlphabet); i++ {
		t[creditAlphabet[i]] = int8(i)
	}
	return
}()

// validCreditCode validates an 18-char code: registration-authority code (1–9, A, N, Y), entity-type
// code (1, 2, 3, 9), 6-digit region whose province is valid (or 10 for national-level bodies), 9-char
// organisation code and the GB 32100 MOD 31 check character. Upper-case only.
func validCreditCode(s string) bool {
	switch s[0] {
	case '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'N', 'Y':
	default:
		return false
	}
	switch s[1] {
	case '1', '2', '3', '9':
	default:
		return false
	}
	if !allDigits(s[2:8]) || !(validProvince(s[2], s[3]) || (s[2] == '1' && s[3] == '0')) {
		return false
	}
	sum := 0
	for k := 0; k < 17; k++ {
		v := creditValue[s[k]]
		if v < 0 {
			return false
		}
		sum += int(v) * creditWeights[k]
	}
	return creditAlphabet[(31-sum%31)%31] == s[17]
}

// scanCreditCode checks every maximal run of [0-9A-Z] that is exactly 18 chars long and not adjacent
// to a lower-case ASCII letter.
func scanCreditCode(s string, out []span) []span {
	n := len(s)
	for i := 0; i < n; i++ {
		if !isDigit(s[i]) && !isUpper(s[i]) {
			continue
		}
		j := i + 1
		for j < n && (isDigit(s[j]) || isUpper(s[j])) {
			j++
		}
		if j-i == 18 && (i == 0 || !isLower(s[i-1])) && (j == n || !isLower(s[j])) && validCreditCode(s[i:j]) {
			out = append(out, span{i, j, entCreditCode})
		}
		i = j - 1
	}
	return out
}

// ---------------------------------------------------------------------------------------------
// license_plate
// ---------------------------------------------------------------------------------------------

func isProvinceRune(r rune) bool {
	switch r {
	case '京', '津', '沪', '渝', '冀', '豫', '云', '辽', '黑', '湘', '皖', '鲁', '新', '苏', '浙', '赣',
		'鄂', '桂', '甘', '晋', '蒙', '陕', '吉', '闽', '贵', '粤', '青', '藏', '川', '宁', '琼':
		return true
	}
	return false
}

// isPlateChar: serial characters of a plate (letters I and O are never used).
func isPlateChar(c byte) bool { return isDigit(c) || (isUpper(c) && c != 'I' && c != 'O') }

// isNEVLetter: energy-type letter of new-energy plates (A–K without I).
func isNEVLetter(c byte) bool { return c >= 'A' && c <= 'K' && c != 'I' }

// scanPlate matches mainland civil plates: province abbreviation (31 Han characters) + issuing-office
// letter A–Z + serial, with an optional single space or "·" before the serial. Upper-case only.
//
//	regular:      5 chars of [0-9A-HJ-NP-Z] containing at least 3 digits            京A12345, 粤B1234C
//	special:      4 such chars (at least 2 digits) + one of 挂 学 警 港 澳            冀B1234挂
//	new energy:   [A-HJK][0-9A-HJ-NP-Z]dddd (small) or ddddd[A-HJK] (large)         沪AD12345, 粤B12345F
//
// The serial must not be followed by another ASCII letter/digit.
func scanPlate(s string, out []span) []span {
	n := len(s)
	for i := 0; i+8 <= n; i++ {
		if c := s[i]; c < 0xE4 || c > 0xE9 {
			continue
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		if w != 3 || !isProvinceRune(r) {
			i += w - 1
			continue
		}
		p := i + 3
		if !isUpper(s[p]) {
			continue
		}
		p++
		if p < n && s[p] == ' ' {
			p++
		} else if p+1 < n && s[p] == 0xC2 && s[p+1] == 0xB7 { // U+00B7 middle dot
			p += 2
		}
		if end := matchPlateSerial(s, p); end > 0 {
			out = append(out, span{i, end, entPlate})
			i = end - 1
		}
	}
	return out
}

func matchPlateSerial(s string, p int) int {
	n := len(s)
	// New-energy (6 chars).
	if p+6 <= n && (p+6 == n || !isAlnum(s[p+6])) {
		small := isNEVLetter(s[p]) && isPlateChar(s[p+1]) && allDigits(s[p+2:p+6])
		large := allDigits(s[p:p+5]) && isNEVLetter(s[p+5])
		if small || large {
			return p + 6
		}
	}
	// Regular (5 chars) or 4 chars + suffix character.
	if p+4 > n {
		return 0
	}
	digits := 0
	for k := 0; k < 4; k++ {
		if !isPlateChar(s[p+k]) {
			return 0
		}
		if isDigit(s[p+k]) {
			digits++
		}
	}
	if p+4 < n && isPlateChar(s[p+4]) {
		if isDigit(s[p+4]) {
			digits++
		}
		if digits >= 3 && (p+5 == n || !isAlnum(s[p+5])) {
			return p + 5
		}
		return 0
	}
	if digits >= 2 && p+7 <= n {
		switch r, _ := utf8.DecodeRuneInString(s[p+4:]); r {
		case '挂', '学', '警', '港', '澳':
			return p + 7
		}
	}
	return 0
}

// ---------------------------------------------------------------------------------------------
// api_key
// ---------------------------------------------------------------------------------------------

func isKeyChar(c byte) bool { return isAlnum(c) || c == '_' || c == '-' }

// runOf returns the end of the run of bytes satisfying f starting at p.
func runOf(s string, p int, f func(byte) bool) int {
	for p < len(s) && f(s[p]) {
		p++
	}
	return p
}

var apiKeyTrigger = func() (t [256]bool) {
	for _, c := range "sALgxe-" {
		t[c] = true
	}
	return
}()

const pemMaxBlock = 16 << 10

// scanAPIKey matches common secret shapes (each must not be preceded by an ASCII letter/digit; JWTs,
// AWS and Google keys additionally not by '-' or '_'):
//
//	sk-[A-Za-z0-9_-]{20,}                       OpenAI / Anthropic / DeepSeek / Moonshot / gateway virtual keys
//	(AKIA|ASIA)[0-9A-Z]{16}                     AWS access key id
//	LTAI[A-Za-z0-9]{12,30}                      Aliyun AccessKey id
//	AIza[A-Za-z0-9_-]{35}                       Google API key
//	gh[pousr]_[A-Za-z0-9]{36,} | github_pat_[A-Za-z0-9_]{22,}   GitHub tokens
//	xox[abprs]-[A-Za-z0-9-]{10,}                Slack tokens
//	eyJ….eyJ….sig                               JWT (three base64url segments, first two ≥ 11 chars)
//	-----BEGIN … PRIVATE KEY----- … -----END … PRIVATE KEY-----   PEM private key (whole block up to
//	                                            16 KiB; when the END line is missing, the header plus the
//	                                            following base64/whitespace run)
func scanAPIKey(s string, out []span) []span {
	n := len(s)
	noEnd := 0
	for i := 0; i < n; i++ {
		c := s[i]
		if !apiKeyTrigger[c] {
			continue
		}
		if c != '-' && i > 0 && isAlnum(s[i-1]) {
			continue
		}
		// Shapes whose body may contain '-'/'_' and that can fail after scanning a long run (JWT,
		// Google keys) are only tried at the start of such a run; otherwise "eyJ-eyJ-eyJ-…" would be
		// re-scanned from every prefix (quadratic).
		if (c == 'e' || c == 'A') && i > 0 && isKeyChar(s[i-1]) {
			continue
		}
		end := 0
		rest := s[i:]
		switch c {
		case 's':
			if strings.HasPrefix(rest, "sk-") {
				if e := runOf(s, i+3, isKeyChar); e-(i+3) >= 20 {
					end = e
				}
			}
		case 'A':
			if strings.HasPrefix(rest, "AKIA") || strings.HasPrefix(rest, "ASIA") {
				e := runOf(s, i+4, func(c byte) bool { return isDigit(c) || isUpper(c) })
				if e-(i+4) == 16 && (e == n || !isAlnum(s[e])) {
					end = e
				}
			} else if strings.HasPrefix(rest, "AIza") {
				if e := runOf(s, i+4, isKeyChar); e-(i+4) == 35 {
					end = e
				}
			}
		case 'L':
			if strings.HasPrefix(rest, "LTAI") {
				if e := runOf(s, i+4, isAlnum); e-(i+4) >= 12 && e-(i+4) <= 30 {
					end = e
				}
			}
		case 'g':
			if len(rest) > 4 && rest[0:2] == "gh" && rest[3] == '_' && strings.IndexByte("pousr", rest[2]) >= 0 {
				if e := runOf(s, i+4, isAlnum); e-(i+4) >= 36 {
					end = e
				}
			} else if strings.HasPrefix(rest, "github_pat_") {
				if e := runOf(s, i+11, isKeyChar); e-(i+11) >= 22 {
					end = e
				}
			}
		case 'x':
			if len(rest) > 5 && rest[0:3] == "xox" && rest[4] == '-' && strings.IndexByte("abprs", rest[3]) >= 0 {
				if e := runOf(s, i+5, isKeyChar); e-(i+5) >= 10 {
					end = e
				}
			}
		case 'e':
			end = matchJWT(s, i)
		case '-':
			end = matchPEM(s, i, &noEnd)
		}
		if end > 0 {
			out = append(out, span{i, end, entAPIKey})
			i = end - 1
		}
	}
	return out
}

func matchJWT(s string, i int) int {
	if !strings.HasPrefix(s[i:], "eyJ") {
		return 0
	}
	e1 := runOf(s, i, isKeyChar)
	if e1-i < 11 || e1 >= len(s) || s[e1] != '.' || !strings.HasPrefix(s[e1+1:], "eyJ") {
		return 0
	}
	e2 := runOf(s, e1+1, isKeyChar)
	if e2-(e1+1) < 11 || e2 >= len(s) || s[e2] != '.' {
		return 0
	}
	return runOf(s, e2+1, isKeyChar)
}

// noEnd memoises the offset up to which no "-----END " marker exists, so that a text made of many
// unterminated headers is searched once rather than once per header.
func matchPEM(s string, i int, noEnd *int) int {
	const begin, tail = "-----BEGIN ", "PRIVATE KEY-----"
	if !strings.HasPrefix(s[i:], begin) {
		return 0
	}
	p := runOf(s, i+len(begin), func(c byte) bool { return isUpper(c) || isDigit(c) || c == ' ' })
	if p-(i+len(begin)) > 40 || !strings.HasSuffix(s[i:p], "PRIVATE KEY") || !strings.HasPrefix(s[p:], "-----") {
		return 0
	}
	hdrEnd := p + 5
	limit := min(len(s), hdrEnd+pemMaxBlock)
	const endMark = "-----END "
	if from := max(hdrEnd, *noEnd-len(endMark)); from < limit {
		if k := strings.Index(s[from:limit], endMark); k >= 0 {
			from += k
			if t := strings.Index(s[from:min(len(s), from+64)], tail); t >= 0 {
				return from + t + len(tail)
			}
		} else {
			*noEnd = limit
		}
	}
	// No END line: swallow the header and whatever looks like key material after it.
	return runOf(s[:limit], hdrEnd, func(c byte) bool {
		return isAlnum(c) || c == '+' || c == '/' || c == '=' || c == '\\' || c == ' ' || c == '\n' || c == '\r' || c == '\t'
	})
}

// ---------------------------------------------------------------------------------------------
// masking
// ---------------------------------------------------------------------------------------------

// appendPIIMask appends the display-safe rendering of the matched text orig to b:
//
//	phone      138****5678 (country-code prefix kept as written; separators dropped)
//	id_card    110101********1234 (first 6 + last 4; 15-digit: 110101*****1234)
//	bank_card  first 4 and last 4 digits kept, other digits → '*', separators kept: 6222 **** **** 1234
//	email      z***@example.com (first byte of the local part + domain)
//	others     [已脱敏:<类别>]
func appendPIIMask(b []byte, ent int, orig string) []byte {
	switch ent {
	case entPhone:
		// The national number is the last 11 digits; everything before its first digit is the prefix.
		k, cnt := len(orig), 0
		var d [11]byte
		for k > 0 && cnt < 11 {
			k--
			if isDigit(orig[k]) {
				cnt++
				d[11-cnt] = orig[k]
			}
		}
		if cnt == 11 {
			b = append(b, orig[:k]...)
			b = append(b, d[0], d[1], d[2], '*', '*', '*', '*', d[7], d[8], d[9], d[10])
			return b
		}
	case entIDCard:
		if len(orig) >= 15 {
			b = append(b, orig[:6]...)
			for k := 0; k < len(orig)-10; k++ {
				b = append(b, '*')
			}
			return append(b, orig[len(orig)-4:]...)
		}
	case entBankCard:
		total := 0
		for k := 0; k < len(orig); k++ {
			if isDigit(orig[k]) {
				total++
			}
		}
		if total >= 12 {
			seen := 0
			for k := 0; k < len(orig); k++ {
				c := orig[k]
				if isDigit(c) {
					if seen >= 4 && seen < total-4 {
						c = '*'
					}
					seen++
				}
				b = append(b, c)
			}
			return b
		}
	case entEmail:
		if at := strings.IndexByte(orig, '@'); at > 0 {
			b = append(b, orig[0])
			b = append(b, "***"...)
			return append(b, orig[at:]...)
		}
	}
	b = append(b, "[已脱敏:"...)
	b = append(b, entityLabels[ent]...)
	return append(b, ']')
}
