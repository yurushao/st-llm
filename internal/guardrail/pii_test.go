package guardrail

import (
	"fmt"
	"strings"
	"testing"
)

func TestHelpersAgainstPublishedSamples(t *testing.T) {
	// Widely published reference numbers, to prove the helpers (and validators) implement the standards.
	if got := makeID("11010519491231002"); got != "11010519491231002X" {
		t.Errorf("GB 11643 sample: %s", got)
	}
	if got := makeCard("411111111111111"); got != "4111111111111111" {
		t.Errorf("Luhn sample: %s", got)
	}
	if got := makeCredit("91350100M000100Y4"); got != "91350100M000100Y43" {
		t.Errorf("GB 32100 sample: %s", got)
	}
}

func TestPhone(t *testing.T) {
	runPIICases(t, "phone", []piiCase{
		{"13812345678", []string{"13812345678"}},
		{"请致电13812345678，谢谢", []string{"13812345678"}},
		{"tel:19912345678.", []string{"19912345678"}},
		{"+8613812345678", []string{"+8613812345678"}},
		{"8613812345678", []string{"8613812345678"}},
		{"+86 13812345678", []string{"+86 13812345678"}},
		{"+86-138-1234-5678", []string{"+86-138-1234-5678"}},
		{"86 138 1234 5678", []string{"86 138 1234 5678"}},
		{"138 1234 5678", []string{"138 1234 5678"}},
		{"138-1234-5678 和 13900001111", []string{"138-1234-5678", "13900001111"}},
		{"a13812345678b", []string{"13812345678"}},
		// negatives
		{"12812345678", nil},        // 12x is not a mobile prefix
		{"10086100861", nil},        // service numbers
		{"1381234567", nil},         // 10 digits
		{"138123456789", nil},       // 12 digits
		{"913812345678", nil},       // part of a longer run
		{"138123456780000", nil},    // part of a longer run
		{"8713812345678", nil},      // wrong country code, 13-digit run
		{"138 1234 56789", nil},     // last group too long
		{"138-1234 5678", nil},      // mixed separators
		{"138 1234 5678 9012", nil}, // more groups follow
		{"138  1234  5678", nil},    // double separators
		{"1733700000", nil},         // unix seconds
		{"1733700000123", nil},      // unix milliseconds
		{"订单号 20241209000123", nil},
	})
}

func TestIDCard(t *testing.T) {
	id1 := "11010519491231002X"
	id2 := makeID("44030619900307851")
	id3 := makeID("31010120000229123") // leap day
	old := "110105491231002"           // legacy 15-digit
	runPIICases(t, "id_card", []piiCase{
		{id1, []string{id1}},
		{strings.ToLower(id1), []string{strings.ToLower(id1)}},
		{"身份证号：" + id2 + "。", []string{id2}},
		{id3 + "," + id1, []string{id3, id1}},
		{"旧证" + old + "号", []string{old}},
		// negatives
		{bumpLast(id2), nil},               // checksum
		{"11010519491231002Y", nil},        // bad check char
		{"110105194912310021", nil},        // X replaced by wrong digit
		{makeID("00010519491231002"), nil}, // invalid province
		{makeID("99010519491231002"), nil}, // invalid province
		{makeID("11010519491331002"), nil}, // month 13
		{makeID("11010519490230002"), nil}, // Feb 30
		{makeID("11010519010229002"), nil}, // 1901 is not a leap year
		{makeID("11010518991231002"), nil}, // before 1900
		{makeID("11010529991231002"), nil}, // in the future
		{id2 + "1", nil},                   // 19 digits
		{"1" + id2, nil},                   // 19 digits
		{id1 + "a", nil},                   // X followed by alnum
		{"110105491331002", nil},           // 15-digit, month 13
		{"990105491231002", nil},           // 15-digit, bad province
		{"202412090001234567", nil},        // date-prefixed order number
		{"173370000012345678", nil},        // timestamp-like
		{strings.Repeat("1", 18), nil},     // repeated digit
		{"1101051949123100", nil},          // 16 digits
	})
}

func TestBankCard(t *testing.T) {
	c16 := "4111111111111111"
	c19 := makeCard("621700001000123456")
	c17 := makeCard("6228480000000123")
	c18 := makeCard("62284800000001234")
	mc2 := makeCard("222100000000000")
	if len(c19) != 19 || len(c17) != 17 || len(c18) != 18 || len(mc2) != 16 {
		t.Fatal("bad fixture")
	}
	runPIICases(t, "bank_card", []piiCase{
		{c16, []string{c16}},
		{"卡号" + c19 + "（工资卡）", []string{c19}},
		{c17, []string{c17}},
		{c18, []string{c18}},
		{mc2, []string{mc2}},
		{"4111 1111 1111 1111", []string{"4111 1111 1111 1111"}},
		{"4111-1111-1111-1111", []string{"4111-1111-1111-1111"}},
		{group4(c19, " "), []string{group4(c19, " ")}},
		{group4(c17, "-"), []string{group4(c17, "-")}},
		{"4111 1111 1111 1111 2024", []string{"4111 1111 1111 1111"}}, // a 4-digit number after a 16-digit card
		{"1234 4111 1111 1111 1111", []string{"4111 1111 1111 1111"}},
		// negatives
		{bumpLast(c16), nil},
		{bumpLast(c19), nil},
		{"4111 1111 1111 1112", nil},
		{"4111 1111-1111 1111", nil},          // mixed separators
		{"4111  1111  1111  1111", nil},       // double separators
		{"411111111111111", nil},              // 15 digits
		{c19 + "0", nil},                      // 20 digits
		{"0000000000000000", nil},             // Luhn-valid but repeated digit
		{"6666666666666666", nil},             // repeated digit
		{makeCard("123456789012345"), nil},    // leading 1
		{makeCard("173370000012345678"), nil}, // 19-digit nanosecond timestamp shape
		{makeCard("20241209000123456"), nil},  // date-prefixed order number (18 digits, leading 2)
		{makeCard("272100000000000"), nil},    // outside the MasterCard 2-series
		{makeCard("7000000000000123"), nil},   // leading 7
		{"41111 1111 1111 111", nil},
	})
}

func TestEmail(t *testing.T) {
	runPIICases(t, "email", []piiCase{
		{"zhangsan@example.com", []string{"zhangsan@example.com"}},
		{"邮箱zhang.san+tag@mail.example.com.cn，谢谢", []string{"zhang.san+tag@mail.example.com.cn"}},
		{"<a_b-c%d@qq.com>", []string{"a_b-c%d@qq.com"}},
		{"12345@163.com;x@y.io", []string{"12345@163.com", "x@y.io"}},
		{"写信给 a@b.cn.", []string{"a@b.cn"}},
		{"..weird@example.org", []string{"weird@example.org"}},
		// negatives
		{"@example.com", nil},
		{"user@", nil},
		{"user@localhost", nil},
		{"user@example.c", nil},
		{"user@example.123", nil},
		{"user@.com", nil},
		{"张三@example.com", nil}, // non-ASCII local part is out of scope
		{"a @ b.com", nil},
		{"推特 @someone 你好", nil},
	})
}

func TestIPv4(t *testing.T) {
	runPIICases(t, "ipv4", []piiCase{
		{"192.168.1.1", []string{"192.168.1.1"}},
		{"服务器10.0.0.255:8080宕机", []string{"10.0.0.255"}},
		{"from 8.8.8.8, 255.255.255.255.", []string{"8.8.8.8", "255.255.255.255"}},
		{"0.0.0.0/0", []string{"0.0.0.0"}},
		// negatives
		{"256.1.1.1", nil},
		{"1.2.3", nil},
		{"1.2.3.4.5", nil},
		{"01.2.3.4", nil},
		{"1.2.3.04", nil},
		{"v1.2.3.4", nil},
		{"1.2.3.4a", nil},
		{"3.14159", nil},
		{"1234.1.1.1", nil},
		{"1..2.3.4", nil},
	})
}

func TestPassport(t *testing.T) {
	runPIICases(t, "passport", []piiCase{
		{"E12345678", []string{"E12345678"}},
		{"护照号G87654321，", []string{"G87654321"}},
		{"EA1234567 EJ7654321", []string{"EA1234567", "EJ7654321"}},
		{"D12345678/S12345678/P12345678", []string{"D12345678", "S12345678", "P12345678"}},
		{"DE1234567 SE1234567 PE1234567", []string{"DE1234567", "SE1234567", "PE1234567"}},
		{"H12345678 K12345678 KJ1234567 MA1234567", []string{"H12345678", "K12345678", "KJ1234567", "MA1234567"}},
		// negatives
		{"e12345678", nil},  // lower case
		{"E1234567", nil},   // too short
		{"E123456789", nil}, // too long
		{"XE12345678", nil}, // preceded by a letter
		{"E12345678A", nil},
		{"EI1234567", nil}, // I is not used
		{"EO1234567", nil},
		{"F12345678", nil},
		{"DA1234567", nil},
		{"M12345678", nil},
		{"E1234 5678", nil},
	})
}

func TestCreditCode(t *testing.T) {
	c1 := "91350100M000100Y43"
	c2 := makeCredit("91110108MA01ABCD5")
	c3 := makeCredit("12100000400000624")
	c4 := makeCredit("51440300MJL123456")
	runPIICases(t, "credit_code", []piiCase{
		{c1, []string{c1}},
		{"统一社会信用代码：" + c2 + "。", []string{c2}},
		{c3 + " " + c4, []string{c3, c4}},
		// negatives
		{c1[:17] + "4", nil},                   // wrong check char
		{strings.ToLower(c1), nil},             // lower case
		{makeCredit("91350100I000100Y4"), nil}, // I is outside the alphabet
		{makeCredit("90350100M000100Y4"), nil}, // invalid entity-type code
		{makeCredit("Z1350100M000100Y4"), nil}, // invalid authority code
		{makeCredit("91990100M000100Y4"), nil}, // invalid province
		{makeCredit("9135A100M000100Y4"), nil}, // region must be numeric
		{c1 + "A", nil},                        // 19 chars
		{"A" + c1, nil},                        // 19 chars
		{c1 + "a", nil},                        // adjacent lower-case letter
		{"202412090001234567", nil},            // 18-digit order number
		{"ABCDEFGHJKLMNPQRTU", nil},
	})
}

func TestLicensePlate(t *testing.T) {
	runPIICases(t, "license_plate", []piiCase{
		{"京A12345", []string{"京A12345"}},
		{"车牌粤B1234C已登记", []string{"粤B1234C"}},
		{"沪AD12345", []string{"沪AD12345"}}, // small new-energy
		{"粤B12345F", []string{"粤B12345F"}}, // large new-energy
		{"浙A·8K888", []string{"浙A·8K888"}},
		{"苏E 12A45", []string{"苏E 12A45"}},
		{"冀B1234挂。", []string{"冀B1234挂"}},
		{"川A1234学，藏A0001警", []string{"川A1234学", "藏A0001警"}},
		{"京A12345、津B54321", []string{"京A12345", "津B54321"}},
		// negatives
		{"京a12345", nil},   // lower case
		{"京12345", nil},    // no office letter
		{"京A1234", nil},    // too short
		{"京A1234567", nil}, // too long
		{"京AABCDE", nil},   // no digits
		{"京AAB1CD", nil},   // too few digits
		{"京A1234I", nil},   // I is never used
		{"京A123O5", nil},   // O is never used
		{"京ALD1234", nil},  // L is not an energy letter and 7 serial chars is not a regular plate
		{"美A12345", nil},   // not a province abbreviation
		{"北京A12345", []string{"京A12345"}},
		{"京A12345x", nil},
	})
}

func TestAPIKey(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyz+abc/123=\nAbCd\n-----END RSA PRIVATE KEY-----"
	pemEsc := `-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----`
	pemCut := "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIIrYSSNQFaA2Hwf1duRSxKtLYX5CB04fSeQ6tF1aY/PuoAoGCCqGSM49"
	sk := "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx0123456789"
	runPIICases(t, "api_key", []piiCase{
		{sk, []string{sk}},
		{"key=" + sk + "&x=1", []string{sk}},
		{"sk-ant-api03-abcdefghijklmnopqrstuvwxyz_-0123", []string{"sk-ant-api03-abcdefghijklmnopqrstuvwxyz_-0123"}},
		{"AKIAIOSFODNN7EXAMPLE", []string{"AKIAIOSFODNN7EXAMPLE"}},
		{"ak: LTAI5tAbCdEfGhIjKlMnOpQr。", []string{"LTAI5tAbCdEfGhIjKlMnOpQr"}},
		{"LTAIabcdefgh1234", []string{"LTAIabcdefgh1234"}},
		{"AIzaSyA1234567890abcdefghijklmnopqrstuv", []string{"AIzaSyA1234567890abcdefghijklmnopqrstuv"}},
		{"ghp_abcdefghijklmnopqrstuvwxyz0123456789", []string{"ghp_abcdefghijklmnopqrstuvwxyz0123456789"}},
		{"github_pat_11ABCDEFG0abcdefghij_klmnopqrstuvwxyz", []string{"github_pat_11ABCDEFG0abcdefghij_klmnopqrstuvwxyz"}},
		{"xoxb-123456789012-abcdefghijkl", []string{"xoxb-123456789012-abcdefghijkl"}},
		{"Bearer " + jwt + " ok", []string{jwt}},
		{"前\n" + pem + "\n后", []string{pem}},
		{pemEsc, []string{pemEsc}},
		{pemCut, []string{pemCut}},
		// negatives
		{"sk-short", nil},
		{"task-abcdefghijklmnopqrstuvwxyz0123", nil}, // "sk-" inside a word
		{"risk-management-and-compliance-policy", nil},
		{"AKIAIOSFODNN7EXAMPL", nil},   // 15 chars after the prefix
		{"AKIAIOSFODNN7EXAMPLEX", nil}, // 17 chars
		{"LTAIshort", nil},
		{"ghp_tooshort", nil},
		{"eyJhbGciOiJIUzI1NiJ9.notajwt.sig", nil},
		{"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", nil},
		{"-----BEGIN PUBLIC KEY-----", nil},
	})
}

func TestDefaultEntities(t *testing.T) {
	text := "手机13812345678 证件11010519491231002X 卡4111111111111111 邮箱a@b.cn IP 10.0.0.1 护照E12345678"
	got := fmt.Sprint(found(t, text))
	want := "[phone=13812345678 id_card=11010519491231002X bank_card=4111111111111111 email=a@b.cn]"
	if got != want {
		t.Errorf("default entities:\n got %s\nwant %s", got, want)
	}
	if _, err := New(nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestOverlappingEntities(t *testing.T) {
	// An 18-digit string that is both a valid ID and a Luhn-valid, plausibly-prefixed card: id_card wins.
	var both string
	for seq := 0; seq < 1000 && both == ""; seq++ {
		id := makeID(fmt.Sprintf("44030619900307%03d", seq))
		if id[17] != 'X' && validCard(id) {
			both = id
		}
	}
	if both == "" {
		t.Fatal("no fixture found")
	}
	if got := fmt.Sprint(found(t, both, "bank_card", "id_card")); got != "[id_card="+both+"]" {
		t.Errorf("id/card overlap: %s", got)
	}
	if got := fmt.Sprint(found(t, both, "bank_card")); got != "[bank_card="+both+"]" {
		t.Errorf("card alone: %s", got)
	}
	// Longest wins: a phone number inside an email address or an API key is not reported separately.
	cases := []struct {
		text string
		ents []string
		want string
	}{
		{"13812345678@163.com", []string{"phone", "email"}, "[email=13812345678@163.com]"},
		{"sk-abcdefghij13812345678klmnopqrst", []string{"phone", "api_key"}, "[api_key=sk-abcdefghij13812345678klmnopqrst]"},
		{"192.168.1.1@example.com", []string{"ipv4", "email"}, "[email=192.168.1.1@example.com]"},
		{"E12345678@qq.com E12345678", []string{"passport", "email"}, "[email=E12345678@qq.com passport=E12345678]"},
		// A phone number and a card next to each other stay separate.
		{"13812345678 4111 1111 1111 1111", []string{"phone", "bank_card"}, "[phone=13812345678 bank_card=4111 1111 1111 1111]"},
	}
	for _, c := range cases {
		if got := fmt.Sprint(found(t, c.text, c.ents...)); got != c.want {
			t.Errorf("%q: got %s want %s", c.text, got, c.want)
		}
	}
	// Determinism: the same input always resolves the same way.
	text := strings.Repeat(both+" 13812345678@163.com 4111-1111-1111-1111 ", 20)
	first := fmt.Sprint(found(t, text, "phone", "id_card", "bank_card", "email", "credit_code"))
	for i := 0; i < 20; i++ {
		if got := fmt.Sprint(found(t, text, "phone", "id_card", "bank_card", "email", "credit_code")); got != first {
			t.Fatal("non-deterministic overlap resolution")
		}
	}
}

func TestMaskExact(t *testing.T) {
	c19 := makeCard("621700001000123456")
	all := entityNames[:]
	cases := []struct{ in, want string }{
		{"张三的手机是13812345678，邮箱zhangsan@example.com，身份证11010519491231002X。",
			"张三的手机是138****5678，邮箱z***@example.com，身份证110105********002X。"},
		{"📞+86 138-1234-5678📞", "📞+86 138****5678📞"},
		{"8613812345678", "86138****5678"},
		{"旧证110105491231002号", "旧证110105*****1002号"},
		{"卡4111 1111 1111 1111尾", "卡4111 **** **** 1111尾"},
		{"卡4111-1111-1111-1111尾", "卡4111-****-****-1111尾"},
		{c19, c19[:4] + "***********" + c19[15:]},
		{group4(c19, " "), c19[:4] + " **** **** ***" + c19[15:16] + " " + c19[16:]},
		{"a@b.cn", "a***@b.cn"},
		{"服务器10.0.0.1宕机", "服务器[已脱敏:IP地址]宕机"},
		{"护照E12345678。", "护照[已脱敏:护照号]。"},
		{"税号91350100M000100Y43，", "税号[已脱敏:统一社会信用代码]，"},
		{"车牌京A12345已登记", "车牌[已脱敏:车牌号]已登记"},
		{"密钥sk-proj-AbCdEfGhIjKlMnOpQrStUvWx结束", "密钥[已脱敏:密钥]结束"},
		{"没有任何敏感信息的文本 with English 12345。", "没有任何敏感信息的文本 with English 12345。"},
		{"13812345678", "138****5678"},
		{"13812345678 13912345678", "138****5678 139****5678"},
	}
	e := mustEngine(t, piiCfg("mask", all...))
	for _, c := range cases {
		got, v := e.Select(nil).CheckInput(bg, c.in)
		if got != c.want {
			t.Errorf("mask(%q)\n   got %q\n  want %q", c.in, got, c.want)
		}
		if (v.Masked > 0) != (c.in != c.want) || v.Masked != len(v.Hits) || v.Blocked {
			t.Errorf("mask(%q): verdict %+v", c.in, v)
		}
	}
	// Hits carry the masked rendering, never the original.
	_, v := e.Select(nil).CheckInput(bg, "电话13812345678")
	if len(v.Hits) != 1 || v.Hits[0] != (Hit{"pii", "phone", "138****5678"}) {
		t.Errorf("hit: %+v", v.Hits)
	}
}

func TestParseEntitiesError(t *testing.T) {
	if _, err := New(cfgList(piiCfg("mask", "phone", "ssn")), nil); err == nil || !strings.Contains(err.Error(), "ssn") {
		t.Errorf("unknown entity: %v", err)
	}
}
