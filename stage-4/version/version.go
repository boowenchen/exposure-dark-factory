// Package version validates and orders the four Stage 2 version schemes.
package version

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
)

type Ecosystem string

const (
	Plain Ecosystem = "plain"
	Wren  Ecosystem = "wren"
	Heron Ecosystem = "heron"
	Crane Ecosystem = "crane"
)

func ValidEcosystem(e Ecosystem) bool { return e == Plain || e == Wren || e == Heron || e == Crane }

// Compare returns -1, 0, or 1 according to the ecosystem's version order.
// It rejects malformed text and version strings longer than 64 bytes.
func Compare(e Ecosystem, a, b string) (int, error) {
	if !ValidEcosystem(e) {
		return 0, fmt.Errorf("invalid ecosystem")
	}
	pa, err := parseCached(e, a)
	if err != nil {
		return 0, err
	}
	pb, err := parseCached(e, b)
	if err != nil {
		return 0, err
	}
	return cmpParsed(e, pa, pb), nil
}

func Validate(e Ecosystem, s string) error { _, err := parseCached(e, s); return err }

type parseCacheKey struct {
	ecosystem Ecosystem
	text      string
}

const parseCacheLimit = 8192

var parseCache = struct {
	sync.RWMutex
	entries map[parseCacheKey]parsed
	keys    []parseCacheKey
	next    int
}{entries: make(map[parseCacheKey]parsed, parseCacheLimit), keys: make([]parseCacheKey, parseCacheLimit)}

func parseCached(e Ecosystem, s string) (parsed, error) {
	key := parseCacheKey{ecosystem: e, text: s}
	parseCache.RLock()
	p, ok := parseCache.entries[key]
	parseCache.RUnlock()
	if ok {
		return p, nil
	}
	p, err := parse(e, s)
	if err != nil {
		return parsed{}, err
	}
	parseCache.Lock()
	if existing, exists := parseCache.entries[key]; exists {
		p = existing
	} else if len(parseCache.entries) < parseCacheLimit {
		parseCache.entries[key] = p
		parseCache.keys[len(parseCache.entries)-1] = key
	} else {
		old := parseCache.keys[parseCache.next]
		delete(parseCache.entries, old)
		parseCache.entries[key] = p
		parseCache.keys[parseCache.next] = key
		parseCache.next = (parseCache.next + 1) % parseCacheLimit
	}
	parseCache.Unlock()
	return p, nil
}

type parsed struct {
	epoch              int64
	release            []int64
	pre                []string
	hasPre             bool
	suffix             string
	suffixNum          int64
	upstream, revision string
}

func parse(e Ecosystem, s string) (parsed, error) {
	bad := func() (parsed, error) { return parsed{}, fmt.Errorf("invalid %s version", e) }
	if len(s) == 0 || len(s) > 64 {
		return bad()
	}
	switch e {
	case Plain:
		parts := strings.Split(s, ".")
		if len(parts) != 3 {
			return bad()
		}
		p := parsed{}
		for _, x := range parts {
			n, ok := number(x, false)
			if !ok {
				return bad()
			}
			p.release = append(p.release, n)
		}
		return p, nil
	case Wren:
		core := s
		if i := strings.IndexByte(core, '+'); i >= 0 {
			if !validIdentifiers(core[i+1:], false) {
				return bad()
			}
			core = core[:i]
			if strings.Contains(core, "+") {
				return bad()
			}
		}
		if strings.Count(core, "-") > 1 { // hyphens are legal inside prerelease IDs, so only split at the first one
		}
		pre := ""
		if i := strings.IndexByte(core, '-'); i >= 0 {
			pre = core[i+1:]
			core = core[:i]
			if !validIdentifiers(pre, true) {
				return bad()
			}
		}
		parts := strings.Split(core, ".")
		if len(parts) != 3 {
			return bad()
		}
		p := parsed{hasPre: pre != ""}
		for _, x := range parts {
			n, ok := number(x, false)
			if !ok {
				return bad()
			}
			p.release = append(p.release, n)
		}
		if p.hasPre {
			p.pre = strings.Split(pre, ".")
			for _, x := range p.pre {
				if digits(x) {
					if _, ok := number(x, false); !ok {
						return bad()
					}
				}
			}
		}
		return p, nil
	case Heron:
		core := s
		p := parsed{}
		if i := strings.IndexByte(core, '!'); i >= 0 {
			if strings.Count(core, "!") != 1 {
				return bad()
			}
			n, ok := number(core[:i], false)
			if !ok {
				return bad()
			}
			p.epoch = n
			core = core[i+1:]
		}
		// Find a terminal suffix; release components themselves contain only digits and dots.
		for _, suf := range []string{".post", ".dev", "rc", "a", "b"} {
			i := strings.LastIndex(core, suf)
			if i >= 0 {
				tail := core[i+len(suf):]
				n, ok := number(tail, false)
				if ok {
					p.suffix = suf
					p.suffixNum = n
					core = core[:i]
					break
				}
			}
		}
		parts := strings.Split(core, ".")
		if len(parts) < 1 || len(parts) > 5 {
			return bad()
		}
		for _, x := range parts {
			n, ok := number(x, false)
			if !ok {
				return bad()
			}
			p.release = append(p.release, n)
		}
		return p, nil
	case Crane:
		core := s
		p := parsed{}
		if i := strings.IndexByte(core, ':'); i >= 0 {
			if strings.Count(core, ":") != 1 {
				return bad()
			}
			n, ok := number(core[:i], false)
			if !ok {
				return bad()
			}
			p.epoch = n
			core = core[i+1:]
		}
		if i := strings.LastIndexByte(core, '-'); i >= 0 {
			p.revision = core[i+1:]
			core = core[:i]
		} else {
			p.revision = "0"
		}
		if core == "" || core[0] < '0' || core[0] > '9' || !cranePart(core) || !cranePart(p.revision) {
			return bad()
		}
		return parsed{epoch: p.epoch, upstream: core, revision: p.revision}, nil
	default:
		return bad()
	}
}
func number(s string, leading bool) (int64, bool) {
	if s == "" || len(s) > 9 || (!leading && len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, e := strconv.ParseInt(s, 10, 64)
	return n, e == nil
}
func digits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func validIdentifiers(s string, pre bool) bool {
	if s == "" {
		return false
	}
	for _, id := range strings.Split(s, ".") {
		if id == "" {
			return false
		}
		for _, c := range id {
			if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-') {
				return false
			}
		}
		if pre && digits(id) {
			if _, ok := number(id, false); !ok {
				return false
			}
		}
	}
	return true
}
func cranePart(s string) bool {
	if s == "" {
		return false
	}
	run := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			run++
			if run > 9 {
				return false
			}
		} else {
			run = 0
		}
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '.' || c == '+' || c == '~') {
			return false
		}
	}
	return true
}
func cmpInt(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
func cmpText(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
func cmpNums(a, b []int64) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if c := cmpInt(a[i], b[i]); c != 0 {
			return c
		}
	}
	if len(a) < len(b) {
		for _, x := range b[n:] {
			if x != 0 {
				return -1
			}
		}
	} else if len(b) < len(a) {
		for _, x := range a[n:] {
			if x != 0 {
				return 1
			}
		}
	}
	return 0
}
func cmpParsed(e Ecosystem, a, b parsed) int {
	switch e {
	case Plain:
		return cmpNums(a.release, b.release)
	case Wren:
		if c := cmpNums(a.release, b.release); c != 0 {
			return c
		}
		if a.hasPre != b.hasPre {
			if !a.hasPre {
				return 1
			}
			return -1
		}
		if a.hasPre {
			n := len(a.pre)
			if len(b.pre) < n {
				n = len(b.pre)
			}
			for i := 0; i < n; i++ {
				x, y := a.pre[i], b.pre[i]
				xn, yn := digits(x), digits(y)
				var c int
				if xn && yn {
					ix, _ := strconv.ParseInt(x, 10, 64)
					iy, _ := strconv.ParseInt(y, 10, 64)
					c = cmpInt(ix, iy)
				} else if xn != yn {
					if xn {
						c = 1
					} else {
						c = -1
					}
				} else {
					c = cmpText(x, y)
				}
				if c != 0 {
					return c
				}
			}
			if len(a.pre) < len(b.pre) {
				return -1
			}
			if len(a.pre) > len(b.pre) {
				return 1
			}
		}
		return 0
	case Heron:
		if c := cmpInt(a.epoch, b.epoch); c != 0 {
			return c
		}
		if c := cmpNums(a.release, b.release); c != 0 {
			return c
		}
		rank := func(s string) int {
			switch s {
			case ".dev":
				return 0
			case "a":
				return 1
			case "b":
				return 2
			case "rc":
				return 3
			case "":
				return 4
			default:
				return 5
			}
		}
		if c := cmpInt(int64(rank(a.suffix)), int64(rank(b.suffix))); c != 0 {
			return c
		}
		return cmpInt(a.suffixNum, b.suffixNum)
	case Crane:
		if c := cmpInt(a.epoch, b.epoch); c != 0 {
			return c
		}
		if c := verrevcmp(a.upstream, b.upstream); c != 0 {
			return c
		}
		return verrevcmp(a.revision, b.revision)
	}
	return 0
}
func orderChar(c byte) int {
	if c == '~' {
		return -1
	}
	if c == 0 {
		return 0
	}
	if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
		return int(c) + 1
	}
	if c == '.' {
		return 300
	}
	if c == '+' {
		return 301
	}
	return int(c) + 1
}
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !(a[i] >= '0' && a[i] <= '9')) || (j < len(b) && !(b[j] >= '0' && b[j] <= '9')) {
			var ac, bc byte
			if i < len(a) && !(a[i] >= '0' && a[i] <= '9') {
				ac = a[i]
			}
			if j < len(b) && !(b[j] >= '0' && b[j] <= '9') {
				bc = b[j]
			}
			if c := cmpInt(int64(orderChar(ac)), int64(orderChar(bc))); c != 0 {
				return c
			}
			if ac != 0 {
				i++
			}
			if bc != 0 {
				j++
			}
		}
		i0, j0 := i, j
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		ia, ib := i, j
		for ia < len(a) && a[ia] >= '0' && a[ia] <= '9' {
			ia++
		}
		for ib < len(b) && b[ib] >= '0' && b[ib] <= '9' {
			ib++
		}
		la, lb := ia-i, ib-j
		if la < lb {
			return -1
		}
		if la > lb {
			return 1
		}
		if c := cmpText(a[i:ia], b[j:ib]); c != 0 {
			return c
		}
		if ia == i && ib == j && i0 == i && j0 == j {
			break
		}
		i, j = ia, ib
	}
	return 0
}
