package rulelang

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

var (
	ssnRe   = regexp.MustCompile(`[0-9]{3}-[0-9]{2}-[0-9]{4}`)
	emailRe = regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`)
)

// benchText is a 2 KiB response that contains none of the rejection phrases (the worst case: every
// phrase is searched for).
func benchText() string {
	s := strings.Repeat("The quarterly report shows Revenue grew by 12% while Costs stayed flat. ", 40)
	return s[:2048]
}

func BenchmarkCompileRejection(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Compile(rejectionProgram, Limits{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRunRejection2K(b *testing.B) {
	p := mustCompile(b, rejectionProgram)
	in := &Input{Texts: []string{benchText()}, InputType: "response"}
	b.SetBytes(2048)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := p.Run(context.Background(), in)
		if err != nil || res.Action != Allow {
			b.Fatal(res, err)
		}
	}
}

func BenchmarkRunRejection2KParallel(b *testing.B) {
	p := mustCompile(b, rejectionProgram)
	in := &Input{Texts: []string{benchText()}, InputType: "response"}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := p.Run(context.Background(), in); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkRunRedactEmail2K(b *testing.B) {
	p := mustCompile(b, tplRedactEmail)
	in := &Input{Texts: []string{benchText()[:2000] + " contact: someone@example.com"}, InputType: "request"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := p.Run(context.Background(), in); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkRunDynamicPatterns: twenty patterns kept in a module-level list (pre-compiled at Compile time).
func BenchmarkRunDynamicPatterns2K(b *testing.B) {
	var src strings.Builder
	src.WriteString("PATTERNS = [\n")
	for _, w := range strings.Fields("password secret token apikey passwd credential ssn iban swift cvv pin otp key cert private bearer oauth cookie session login") {
		src.WriteString("    r\"(?i)\\b" + w + "\\s*[:=]\\s*\\S+\",\n")
	}
	src.WriteString("]\n" + fn + "    for text in inputs[\"texts\"]:\n        for p in PATTERNS:\n            if regex_match(text, p):\n                return block(\"secret\")\n    return allow()\n")
	p := mustCompile(b, src.String())
	in := &Input{Texts: []string{benchText()}, InputType: "request"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := p.Run(context.Background(), in)
		if err != nil || res.Action != Allow {
			b.Fatal(res, err)
		}
	}
}
