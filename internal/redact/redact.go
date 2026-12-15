package redact

import "regexp"

const Mask = "[REDACTED]"

var patterns = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{40,}\b`),
	regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`),
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),
	regexp.MustCompile(`\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}\b`),
	regexp.MustCompile(`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
	regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^:/\s"']+:)[^@/\s"']+(@)`),
}

var assignment = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth)[A-Za-z0-9_\-]*(?:\\*["'])?\s*[:=]\s*\\*["'])([^"'\s]{4,}?)(\\*["'])`)

func String(s string) string {
	for i, re := range patterns {
		if i == len(patterns)-1 {
			s = re.ReplaceAllString(s, "${1}"+Mask+"${2}")
			continue
		}
		s = re.ReplaceAllString(s, Mask)
	}
	return assignment.ReplaceAllString(s, "${1}"+Mask+"${3}")
}

func Bytes(b []byte) ([]byte, bool) {
	out := String(string(b))
	return []byte(out), out != string(b)
}
