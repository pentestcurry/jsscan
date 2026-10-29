package brute

import (
	"os"
	"strings"
)

type Permutator struct {
	separators []string
	prefixes   []string
	suffixes   []string
	leetMap    map[rune]rune
}

func NewPermutator() *Permutator {
	return &Permutator{
		separators: []string{"-", "", ".", "_"},
		prefixes:   []string{"", "dev", "staging", "test", "prod", "api", "admin", "app", "web", "mail", "vpn", "git", "ci", "cdn", "static", "assets", "media", "img", "images", "js", "css", "api-v1", "api-v2", "v1", "v2", "beta", "alpha", "demo", "sandbox", "preprod", "uat", "qa", "stage"},
		suffixes:   []string{"", "dev", "staging", "test", "prod", "api", "admin", "app", "web", "mail", "vpn", "git", "ci", "cdn", "backup", "bak", "old", "new", "tmp", "temp", "dev1", "dev2", "test1", "test2", "prod1", "prod2", "01", "02", "1", "2", "3"},
		leetMap: map[rune]rune{
			'a': '4', 'A': '4',
			'e': '3', 'E': '3',
			'i': '1', 'I': '1',
			'o': '0', 'O': '0',
			's': '5', 'S': '5',
			't': '7', 'T': '7',
			'g': '9', 'G': '9',
			'b': '8', 'B': '8',
		},
	}
}

func (p *Permutator) Generate(base string) []string {
	base = strings.TrimSpace(strings.ToLower(base))
	if base == "" {
		return nil
	}

	seen := make(map[string]struct{})
	var out []string

	parts := strings.Split(base, ".")
	if len(parts) < 2 {
		return nil
	}
	subdomain := parts[0]
	domain := strings.Join(parts[1:], ".")

	p.addIfNew(seen, &out, subdomain+"."+domain)

	for _, sep := range p.separators {
		for _, prefix := range p.prefixes {
			if prefix == "" {
				continue
			}
			candidate := prefix + sep + subdomain + "." + domain
			p.addIfNew(seen, &out, candidate)
		}
		for _, suffix := range p.suffixes {
			if suffix == "" {
				continue
			}
			candidate := subdomain + sep + suffix + "." + domain
			p.addIfNew(seen, &out, candidate)
		}
		for _, prefix := range p.prefixes {
			for _, suffix := range p.suffixes {
				if prefix == "" && suffix == "" {
					continue
				}
				candidate := prefix + sep + subdomain + sep + suffix + "." + domain
				p.addIfNew(seen, &out, candidate)
			}
		}
	}

	leet := p.leetTransform(subdomain)
	if leet != subdomain {
		p.addIfNew(seen, &out, leet+"."+domain)
		for _, sep := range p.separators {
			for _, prefix := range p.prefixes {
				if prefix == "" {
					continue
				}
				p.addIfNew(seen, &out, prefix+sep+leet+"."+domain)
			}
			for _, suffix := range p.suffixes {
				if suffix == "" {
					continue
				}
				p.addIfNew(seen, &out, leet+sep+suffix+"."+domain)
			}
		}
	}

	for _, prefix := range p.prefixes {
		if prefix == "" {
			continue
		}
		p.addIfNew(seen, &out, prefix+"."+domain)
	}

	return out
}

func (p *Permutator) leetTransform(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if leet, ok := p.leetMap[r]; ok {
			b.WriteRune(leet)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (p *Permutator) addIfNew(seen map[string]struct{}, out *[]string, s string) {
	if _, ok := seen[s]; ok {
		return
	}
	if !isValidHostname(s) {
		return
	}
	seen[s] = struct{}{}
	*out = append(*out, s)
}

func isValidHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	dot := strings.LastIndexByte(h, '.')
	if dot < 0 {
		return false
	}
	tld := h[dot+1:]
	if len(tld) < 2 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		c := tld[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	labelLen := 0
	for i := 0; i <= len(h); i++ {
		if i < len(h) && h[i] != '.' {
			c := h[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
			labelLen++
			continue
		}
		if labelLen == 0 || labelLen > 63 {
			return false
		}
		labelLen = 0
	}
	return true
}

type WordlistPermutator struct {
	words []string
}

func NewWordlistPermutator(words []string) *WordlistPermutator {
	seen := make(map[string]struct{})
	var uniq []string
	for _, w := range words {
		w = strings.TrimSpace(strings.ToLower(w))
		if w == "" || strings.ContainsAny(w, " \t\n\r") {
			continue
		}
		if _, ok := seen[w]; ok {
			continue
		}
		seen[w] = struct{}{}
		uniq = append(uniq, w)
	}
	return &WordlistPermutator{words: uniq}
}

func (w *WordlistPermutator) Combine(baseDomain string, maxComb int) []string {
	baseDomain = strings.TrimSpace(strings.ToLower(baseDomain))
	if baseDomain == "" || !strings.Contains(baseDomain, ".") {
		return nil
	}

	seen := make(map[string]struct{})
	var out []string

	for _, w := range w.words {
		candidate := w + "." + baseDomain
		if isValidHostname(candidate) {
			seen[candidate] = struct{}{}
			out = append(out, candidate)
			if maxComb > 0 && len(out) >= maxComb {
				return out
			}
		}
	}

	for i, w1 := range w.words {
		for _, w2 := range w.words {
			if maxComb > 0 && len(out) >= maxComb {
				return out
			}
			for _, sep := range []string{"-", "", "_"} {
				candidate := w1 + sep + w2 + "." + baseDomain
				if isValidHostname(candidate) {
					if _, ok := seen[candidate]; !ok {
						seen[candidate] = struct{}{}
						out = append(out, candidate)
					}
				}
			}
		}
		if i > 100 {
			break
		}
	}

	return out
}

func LoadWordlist(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var words []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words = append(words, line)
	}
	return words, nil
}

func DefaultWordlist() []string {
	return []string{
		"www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
		"ns3", "ns4", "dns1", "dns2", "dns3", "dns4", "mx1", "mx2", "mx3",
		"vpn", "remote", "ssh", "git", "svn", "hg", "cvs", "cpanel", "whm",
		"plesk", "webdisk", "autodiscover", "autoconfig", "m", "mobile",
		"api", "api-v1", "api-v2", "v1", "v2", "v3", "graphql", "rest",
		"dev", "development", "staging", "stage", "test", "testing", "qa",
		"prod", "production", "live", "app", "application", "admin", "administrator",
		"dashboard", "panel", "control", "manage", "management", "portal",
		"secure", "security", "ssl", "tls", "vpn", "ssh", "sftp", "ftps",
		"cdn", "static", "assets", "media", "images", "img", "js", "css",
		"fonts", "font", "download", "uploads", "files", "file", "docs", "doc",
		"help", "support", "kb", "knowledge", "wiki", "blog", "news", "press",
		"shop", "store", "cart", "checkout", "payment", "pay", "billing",
		"account", "accounts", "user", "users", "profile", "profiles",
		"login", "signin", "signup", "register", "auth", "oauth", "sso",
		"ldap", "ad", "activedirectory", "radius", "kerberos",
		"monitor", "monitoring", "metrics", "grafana", "prometheus", "kibana",
		"log", "logs", "logging", "elasticsearch", "logstash", "fluentd",
		"jenkins", "ci", "cd", "build", "deploy", "deployment", "pipeline",
		"gitlab", "github", "bitbucket", "gitea", "gogs", "svn", "hg",
		"jira", "confluence", "redmine", "trac", "bugzilla",
		"db", "database", "sql", "mysql", "postgres", "postgresql", "mongo",
		"redis", "memcached", "rabbitmq", "kafka", "mq", "queue",
		"docker", "k8s", "kubernetes", "swarm", "mesos", "nomad",
		"registry", "harbor", "nexus", "artifactory", "npm", "pypi",
		"backup", "backups", "bak", "old", "archive", "archives",
		"temp", "tmp", "test1", "test2", "dev1", "dev2", "stage1", "stage2",
		"internal", "intranet", "corp", "corporate", "office", "hq",
		"partner", "partners", "vendor", "vendors", "client", "clients",
		"customer", "customers", "demo", "sandbox", "playground", "try",
		"status", "health", "ping", "uptime", "down", "maintenance",
		"mail", "email", "smtp", "imap", "pop3", "pop", "webmail", "roundcube",
		"calendar", "cal", "contacts", "addressbook", "drive", "files",
		"cloud", "storage", "backup", "sync", "share", "nextcloud", "owncloud",
		"wiki", "docs", "documentation", "readme", "changelog", "releases",
		"security", "vuln", "vulnerability", "pentest", "bugbounty", "hackerone",
		"beta", "alpha", "gamma", "delta", "rc", "release", "canary",
		"edge", "nightly", "latest", "stable", "lts", "current", "previous",
	}
}
