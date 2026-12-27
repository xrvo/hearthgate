// Looking up a hostname's CAA records, which say who may issue its
// certificate (RFC 8659). Go's net package can't ask for them, so this sends
// the query itself to the servers in /etc/resolv.conf, over UDP and, for a
// truncated answer, TCP. Answers are unauthenticated and untrusted: every
// length, count and pointer is checked, and only the answer to the question
// asked counts. check_caa.go says what the records mean.

package project

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	dnsTypeCNAME = 5
	dnsTypeSOA   = 6
	dnsTypeCAA   = 257
	dnsClassIN   = 1

	caaMaxRecords = 32   // CAA records kept from one answer; more is an error
	caaMaxValue   = 1024 // bytes of one record's value; more is an error
	caaMaxAliases = 8    // CNAMEs followed from one name
	caaMaxUDP     = 4096
	caaTryTimeout = 2 * time.Second
	caaRounds     = 2 // times each server is asked: a datagram can get lost
	caaMaxServers = 3
	caaMaxKeep    = 24 * time.Hour // the longest Keep
)

// CAARecord is one CAA record. Tag is lower case; Value is untrusted bytes.
type CAARecord struct {
	Flags uint8
	Tag   string
	Value string
}

// CAAFound is the closest set of CAA records for a hostname: Name is where
// they are (the hostname or a parent) and Alias the name a CNAME there led
// to, or "". No records anywhere is a CAAFound with no Records and no error.
type CAAFound struct {
	Name    string
	Alias   string
	Records []CAARecord
	// HostAlias is what the hostname itself is a CNAME for, or "": such a
	// name can't have a record of its own.
	HostAlias string
	// Keep is how long the DNS server may go on giving this answer: the
	// longest time to live of what it was made from. A record added or
	// changed since may show only then.
	Keep time.Duration
}

// At is the name that owns the records.
func (f CAAFound) At() string {
	if f.Alias != "" {
		return f.Alias
	}
	return f.Name
}

var (
	errDNSMessage  = errors.New("the DNS server's answer is malformed")
	errDNSNotOurs  = errors.New("the DNS server answered another question")
	errDNSNoAnswer = errors.New("no answer from the DNS server")
)

// LookupCAA finds host's CAA records with the servers in /etc/resolv.conf,
// as a certificate authority would. An error is no answer, not "no record",
// in words for a page. ctx bounds the whole lookup.
func LookupCAA(ctx context.Context, host string) (CAAFound, error) {
	servers, err := dnsServers("/etc/resolv.conf")
	if err != nil || len(servers) == 0 {
		return CAAFound{}, errors.New("no DNS server is set")
	}
	return lookupCAA(ctx, servers, host)
}

// lookupCAA finds host's relevant CAA records: host's own, else its closest
// parent's, up to the top-level domain. CNAMEs are followed at each level,
// and the climb goes by the names of host, not of the alias (RFC 8659 § 3).
// An error at any level before a record is found ends it, as at a CA:
// there may be records behind it.
func lookupCAA(ctx context.Context, servers []netip.AddrPort, host string) (CAAFound, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	hostAlias, keep := "", time.Duration(0)
	for name := host; name != ""; {
		f, err := lookupCAAAt(ctx, servers, name)
		if err != nil {
			return CAAFound{}, fmt.Errorf("%s: %w", name, err)
		}
		if name == host {
			hostAlias = f.Alias
		}
		_, parent, more := strings.Cut(name, ".")
		if more { // nobody here adds a record to a top-level domain
			keep = max(keep, f.Keep)
		}
		if len(f.Records) > 0 {
			f.HostAlias, f.Keep = hostAlias, keep
			return f, nil
		}
		name = parent
	}
	return CAAFound{HostAlias: hostAlias, Keep: keep}, nil
}

func lookupCAAAt(ctx context.Context, servers []netip.AddrPort, name string) (CAAFound, error) {
	at, keep := name, time.Duration(0)
	for range caaMaxAliases {
		a, err := queryCAA(ctx, servers, at)
		if err != nil {
			return CAAFound{}, err
		}
		keep = max(keep, a.keep)
		if len(a.recs) > 0 || a.end == at { // the answer, or none here
			f := CAAFound{Name: name, Records: a.recs, Keep: keep}
			if a.end != name {
				f.Alias = a.end
			}
			return f, nil
		}
		at = a.end // an alias with no records in the same answer: ask for its target
	}
	return CAAFound{}, errors.New("too many CNAMEs")
}

// caaAnswer is one answer: the records at end, the name the CNAMEs in it lead
// to, and how long it may be repeated.
type caaAnswer struct {
	recs  []CAARecord
	end   string
	trunc bool
	keep  time.Duration
}

// queryCAA asks the servers in turn and returns the first usable answer.
func queryCAA(ctx context.Context, servers []netip.AddrPort, name string) (a caaAnswer, err error) {
	err = errDNSNoAnswer
	for range caaRounds {
		for _, s := range servers {
			if ctx.Err() != nil {
				return caaAnswer{}, err
			}
			if a, err = askCAA(ctx, s, name); err == nil {
				return a, nil
			}
		}
	}
	return caaAnswer{}, err
}

func askCAA(ctx context.Context, server netip.AddrPort, name string) (caaAnswer, error) {
	var idb [2]byte
	rand.Read(idb[:]) // never fails (Go 1.24)
	id := binary.BigEndian.Uint16(idb[:])
	q, err := caaQuery(id, name, dnsTypeCAA)
	if err != nil {
		return caaAnswer{}, err
	}
	a, err := exchangeCAA(ctx, "udp", server, q, id, name)
	if err == nil && a.trunc {
		a, err = exchangeCAA(ctx, "tcp", server, q, id, name)
		if err == nil && a.trunc {
			err = errors.New("answer truncated over TCP")
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = errDNSNoAnswer // Go's own words hold addresses and ports
	}
	return a, err
}

// exchangeCAA sends q and reads its answer. The socket is new for each
// question, so its port is random, and connected, so only the server's own
// datagrams arrive.
func exchangeCAA(ctx context.Context, network string, server netip.AddrPort, q []byte, id uint16, name string) (a caaAnswer, err error) {
	ctx, cancel := context.WithTimeout(ctx, caaTryTimeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, network, server.String())
	if err != nil {
		return a, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if network == "tcp" {
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			return a, err
		}
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return a, err
		}
		msg := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, msg); err != nil {
			return a, err
		}
		a.recs, a.end, a.trunc, err = parseCAAAnswer(msg, id, name)
		a.keep = answerKeep(msg)
		return a, err
	}
	if _, err := c.Write(q); err != nil {
		return a, err
	}
	buf := make([]byte, caaMaxUDP)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return a, err
		}
		a.recs, a.end, a.trunc, err = parseCAAAnswer(buf[:n], id, name)
		if errors.Is(err, errDNSNotOurs) {
			continue // keep waiting until the deadline
		}
		a.keep = answerKeep(buf[:n])
		return a, err
	}
}

func caaQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) // recursion desired, one question
	if name == "" || len(name) > 253 {
		return nil, fmt.Errorf("bad name %q", name)
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("bad name %q", name)
		}
		b = append(append(b, byte(len(label))), label...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, dnsClassIN), nil
}

// parseCAAAnswer reads the answer to name's CAA question: the records at the
// end of the CNAMEs in it, and that end (name itself without one).
func parseCAAAnswer(msg []byte, id uint16, name string) (recs []CAARecord, end string, trunc bool, err error) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg) != id {
		return nil, "", false, errDNSNotOurs
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 || flags&0x7800 != 0 || binary.BigEndian.Uint16(msg[4:]) != 1 { // an answer, a plain query, one question
		return nil, "", false, errDNSMessage
	}
	qname, off, err := readDNSName(msg, 12)
	if err != nil {
		return nil, "", false, err
	}
	if len(msg) < off+4 || qname != name || binary.BigEndian.Uint16(msg[off:]) != dnsTypeCAA || binary.BigEndian.Uint16(msg[off+2:]) != dnsClassIN {
		return nil, "", false, errDNSNotOurs
	}
	off += 4
	if flags&0x0200 != 0 {
		return nil, "", true, nil
	}
	switch rcode := flags & 0xf; rcode {
	case 0, 3: // NOERROR, NXDOMAIN (no record here; a parent may have one)
	case 2:
		return nil, "", false, errors.New("the DNS server couldn't answer (SERVFAIL)")
	default:
		return nil, "", false, fmt.Errorf("the DNS server refused the question (code %d)", rcode)
	}

	type owned struct {
		name string
		rec  CAARecord
	}
	var caas []owned
	alias := map[string]string{}
	for range binary.BigEndian.Uint16(msg[6:]) {
		owner, o, err := readDNSName(msg, off)
		if err != nil {
			return nil, "", false, err
		}
		if len(msg) < o+10 {
			return nil, "", false, errDNSMessage
		}
		typ, class := binary.BigEndian.Uint16(msg[o:]), binary.BigEndian.Uint16(msg[o+2:])
		data := o + 10
		off = data + int(binary.BigEndian.Uint16(msg[o+8:]))
		if off > len(msg) {
			return nil, "", false, errDNSMessage
		}
		if class != dnsClassIN {
			continue
		}
		switch typ {
		case dnsTypeCNAME:
			to, n, err := readDNSName(msg, data)
			if err != nil || n != off {
				return nil, "", false, errDNSMessage
			}
			alias[owner] = to
		case dnsTypeCAA:
			r, err := readCAA(msg[data:off])
			if err != nil {
				return nil, "", false, err
			}
			if len(caas) == caaMaxRecords {
				return nil, "", false, errors.New("too many CAA records")
			}
			caas = append(caas, owned{owner, r})
		}
	}
	end = name
	for range caaMaxAliases {
		to, ok := alias[end]
		if !ok {
			break
		}
		end = to
	}
	if _, more := alias[end]; more {
		return nil, "", false, errors.New("too many CNAMEs")
	}
	for _, c := range caas {
		if c.name == end {
			recs = append(recs, c.rec)
		}
	}
	return recs, end, false, nil
}

// answerKeep is how long a DNS server may repeat the answer in msg, from its
// first two sections: the longest time to live of its CNAME and CAA records
// or, for "no record", of the zone's SOA (RFC 2308 § 5). It is 0 when msg
// doesn't say, or can't be read that far.
func answerKeep(msg []byte) time.Duration {
	if len(msg) < 12 {
		return 0
	}
	_, off, err := readDNSName(msg, 12)
	if err != nil {
		return 0
	}
	off += 4
	var longest uint32
	for range int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) {
		_, o, err := readDNSName(msg, off)
		if err != nil || len(msg) < o+10 {
			break
		}
		typ, ttl, size := binary.BigEndian.Uint16(msg[o:]), binary.BigEndian.Uint32(msg[o+4:]), int(binary.BigEndian.Uint16(msg[o+8:]))
		if off = o + 10 + size; off > len(msg) {
			break
		}
		switch {
		case typ == dnsTypeSOA && size >= 22: // two names and five numbers, the last of them the limit
			ttl = min(ttl, binary.BigEndian.Uint32(msg[off-4:]))
		case typ != dnsTypeCNAME && typ != dnsTypeCAA:
			continue
		}
		if ttl < 1<<31 { // more is no time to live (RFC 2181 § 8)
			longest = max(longest, ttl)
		}
	}
	return min(time.Duration(longest)*time.Second, caaMaxKeep)
}

func readCAA(b []byte) (CAARecord, error) {
	if len(b) < 2 || b[1] == 0 || len(b) > caaMaxValue {
		return CAARecord{}, errDNSMessage
	}
	end := 2 + int(b[1]) // an int: 2+b[1] wraps around at 254
	if len(b) < end {
		return CAARecord{}, errDNSMessage
	}
	tag := strings.ToLower(string(b[2:end]))
	for _, c := range []byte(tag) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return CAARecord{}, errDNSMessage
		}
	}
	return CAARecord{Flags: b[0], Tag: tag, Value: string(b[end:])}, nil
}

// readDNSName reads the name at off, lower case without the last dot, and the
// offset after it. Each compression pointer must point before the part of
// the name it ends, so a loop is impossible.
func readDNSName(msg []byte, off int) (string, int, error) {
	var b strings.Builder
	next, limit := -1, off
	for {
		if off >= len(msg) {
			return "", 0, errDNSMessage
		}
		n := int(msg[off])
		switch {
		case n == 0:
			if next < 0 {
				next = off + 1
			}
			return b.String(), next, nil
		case n < 64:
			if off+1+n > len(msg) || b.Len()+1+n > 254 {
				return "", 0, errDNSMessage
			}
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			for _, c := range msg[off+1 : off+1+n] {
				if c <= ' ' || c >= 0x7f || c == '.' || c == '\\' {
					return "", 0, errDNSMessage // no name asked for or followed here has one
				}
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				b.WriteByte(c)
			}
			off += 1 + n
		case n >= 0xc0:
			if off+2 > len(msg) {
				return "", 0, errDNSMessage
			}
			if next < 0 {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			if off >= limit {
				return "", 0, errDNSMessage
			}
			limit = off
		default:
			return "", 0, errDNSMessage
		}
	}
}

// dnsServers reads the nameserver lines of a resolv.conf.
func dnsServers(path string) ([]netip.AddrPort, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []netip.AddrPort
	for s := bufio.NewScanner(io.LimitReader(f, 64<<10)); s.Scan() && len(out) < caaMaxServers; {
		if w := strings.Fields(s.Text()); len(w) >= 2 && w[0] == "nameserver" {
			if a, err := netip.ParseAddr(w[1]); err == nil {
				out = append(out, netip.AddrPortFrom(a, 53))
			}
		}
	}
	return out, nil
}
