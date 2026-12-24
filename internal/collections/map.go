// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"regexp"
	"slices"
	"strings"
	"unsafe"

	"github.com/ad3n/coraza/v3/collection"
	"github.com/ad3n/coraza/v3/internal/corazarules"
	utils "github.com/ad3n/coraza/v3/internal/strings"
	"github.com/ad3n/coraza/v3/types"
	"github.com/ad3n/coraza/v3/types/variables"
)

type MatchNameCache struct {
	entries [8]struct{ name, folded string }
	next    uint8
}

// Map is a default collection.Map.
type Map struct {
	data map[string][]keyValue
	// appends holds the buffers of values extended by Append, by key.
	appends map[string]*appendBuf
	// aliases holds extra names for the same values. Key lookups and name
	// listings see them; FindAll, sizes and limits do not.
	aliases map[string][]keyValue
	// lastKey and lastLower remember the previous Add key, as given and as stored,
	// so a repeated key is not lower-cased or looked up again.
	lastKey, lastLower string
	// keys lists the keys of data in first-insertion order, so output is deterministic.
	keys    []string
	singles []keyValue
	// totalValues tracks TotalValues incrementally so it stays O(1) to read;
	// summing len(values) across every key on each call made checkArgumentLimit
	// (called once per Add) quadratic in the number of distinct keys.
	totalValues int
	// maxLen is the most keys Remove saw since the last Reset; deleting keys does not shrink the table.
	maxLen int
	// totalSize tracks the summed len(key)+len(value) of every stored value
	// incrementally, so SizeCollection (ARGS_COMBINED_SIZE) reads it in O(1)
	// instead of walking every argument on each macro expansion.
	totalSize       int
	isCaseSensitive bool
	variable        variables.RuleVariable
}

// appendBuf is a value being extended; last is the string it last stored.
type appendBuf struct {
	last string
	b    strings.Builder
}

var _ collection.Map = &Map{}

// NewMap creates a new Map. By default, the Map key is case insensitive.
func NewMap(variable variables.RuleVariable) *Map {
	return &Map{
		isCaseSensitive: false,
		variable:        variable,
	}
}

// NewCaseSensitiveKeyMap creates a new Map with case sensitive keys.
func NewCaseSensitiveKeyMap(variable variables.RuleVariable) *Map {
	return &Map{
		isCaseSensitive: true,
		variable:        variable,
	}
}

func (c *Map) Get(key string) []string {
	if len(c.data) == 0 {
		return nil
	}
	if !c.isCaseSensitive {
		key = utils.ToLower(key)
	}
	values := c.data[key]
	if len(values) == 0 {
		return nil
	}
	result := make([]string, len(values))
	for i, v := range values {
		result[i] = v.value
	}
	return result
}

// GetFirst returns the first value stored for key without copying the others.
func (c *Map) GetFirst(key string) (string, bool) {
	if len(c.data) == 0 {
		return "", false
	}
	values := c.lookupFirstKey(key)
	if len(values) == 0 {
		return "", false
	}
	return values[0].value, true
}

// Map lookup does not retain the key. Fold short ASCII names on the stack
// while preserving ToLower's handling of Unicode and invalid UTF-8.
func (c *Map) lookupFirstKey(key string) []keyValue {
	if c.isCaseSensitive {
		return c.data[key]
	}
	for i := 0; i < len(key); i++ {
		if key[i] >= 128 {
			return c.data[utils.ToLower(key)]
		}
		if key[i] < 'A' || key[i] > 'Z' {
			continue
		}
		var folded [128]byte
		if len(key) > len(folded) {
			return c.data[utils.ToLower(key)]
		}
		copy(folded[:], key[:i])
		for ; i < len(key); i++ {
			ch := key[i]
			if ch >= 128 {
				return c.data[utils.ToLower(key)]
			}
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			folded[i] = ch
		}
		return c.data[string(folded[:len(key)])]
	}
	return c.data[key]
}

// First returns the first value in insertion order, without copying the others.
func (c *Map) First() (string, bool) {
	for _, k := range c.keys {
		if values := c.data[k]; len(values) > 0 {
			return values[0].value, true
		}
	}
	return "", false
}

// CountValues returns how many values are stored under key, without copying them.
func (c *Map) CountValues(key string) int {
	if !c.isCaseSensitive {
		key = utils.ToLower(key)
	}
	return len(c.data[key])
}

// FindRegex returns all map elements whose key matches the regular expression.
func (c *Map) FindRegex(key *regexp.Regexp) []types.MatchData {
	n := 0
	// Collect matching data slices in a single pass to avoid evaluating the regex twice per key.
	var matched [][]keyValue
	for _, k := range c.keys {
		data := c.data[k]
		if utils.MatchKeyRegex(key, k) {
			n += len(data)
			matched = append(matched, data)
		}
	}
	for k, data := range c.aliases {
		if utils.MatchKeyRegex(key, k) {
			n += len(data)
			matched = append(matched, data)
		}
	}
	if n == 0 {
		return nil
	}
	buf := make([]corazarules.MatchData, n)
	result := make([]types.MatchData, n)
	i := 0
	for _, data := range matched {
		for _, d := range data {
			buf[i] = corazarules.MatchData{
				Variable_: c.variable,
				Key_:      d.key,
				Value_:    d.value,
			}
			result[i] = &buf[i]
			i++
		}
	}
	return result
}

// FindString returns all map elements whose key matches the string.
func (c *Map) FindString(key string) []types.MatchData {
	if key == "" {
		return c.FindAll()
	}
	if len(c.data) == 0 {
		return nil
	}
	if !c.isCaseSensitive {
		key = utils.ToLower(key)
	}
	e := c.data[key]
	if al := c.aliases[key]; len(al) > 0 {
		e = append(e[:len(e):len(e)], al...)
	}
	if len(e) == 0 {
		return nil
	}
	buf := make([]corazarules.MatchData, len(e))
	result := make([]types.MatchData, len(e))
	for i, aVar := range e {
		buf[i] = corazarules.MatchData{
			Variable_: c.variable,
			Key_:      aVar.key,
			Value_:    aVar.value,
		}
		result[i] = &buf[i]
	}
	return result
}

// FindAll returns all map elements.
func (c *Map) FindAll() []types.MatchData {
	n := 0
	for _, data := range c.data {
		n += len(data)
	}
	if n == 0 {
		return nil
	}
	buf := make([]corazarules.MatchData, n)
	result := make([]types.MatchData, n)
	i := 0
	for _, k := range c.keys {
		for _, d := range c.data[k] {
			buf[i] = corazarules.MatchData{
				Variable_: c.variable,
				Key_:      d.key,
				Value_:    d.value,
			}
			result[i] = &buf[i]
			i++
		}
	}
	return result
}

// Copy returns an independent deep copy of the map.
func (c *Map) Copy() *Map {
	cp := &Map{
		isCaseSensitive: c.isCaseSensitive,
		variable:        c.variable,
		data:            make(map[string][]keyValue, len(c.data)),
		totalValues:     c.totalValues,
		totalSize:       c.totalSize,
		// keys preserves insertion order: FindAll/Format walk it, not c.data.
		keys: append([]string(nil), c.keys...),
	}
	values := make([]keyValue, c.totalValues)
	for k, v := range c.data {
		if len(v) == 0 {
			cp.data[k] = nil
			continue
		}
		copy(values, v)
		cp.data[k] = values[:len(v):len(v)]
		values = values[len(v):]
	}
	return cp
}

func (c *Map) single(value keyValue) []keyValue {
	i := len(c.singles)
	if i >= maxRetainedKeys {
		return []keyValue{value}
	}

	c.singles = append(c.singles, value)
	return c.singles[i : i+1 : i+1]
}

// Add adds a new key-value pair to the map.
func (c *Map) Add(key string, value string) {
	aVal := keyValue{key: key, value: value}
	// The key of the previous Add is already listed (Remove and Reset forget it),
	// so a repeated key costs one map lookup and no lower-casing.
	if key != c.lastKey || c.lastLower == "" {
		stored := key
		if !c.isCaseSensitive {
			stored = utils.ToLower(key)
		}
		c.addKey(stored)
		c.lastKey, c.lastLower = key, stored
	}
	c.addValue(c.lastLower, aVal)
}

// AddMatch folds a keyless matched variable name into transaction storage.
func (c *NamedCollection) AddMatch(name, value string, blocks *utils.TextBlocks) {
	if blocks == nil || name == c.lastKey || c.isCaseSensitive {
		c.Add(name, value)
		return
	}
	c.lastKey, c.lastLower = name, blocks.Lower(name)
	c.addKey(c.lastLower)
	c.addValue(c.lastLower, keyValue{key: name, value: value})
}

func sameMatchName(name, variable, key string) bool {
	return len(name) == len(variable)+1+len(key) && name[len(variable)] == ':' && name[:len(variable)] == variable && name[len(variable)+1:] == key
}

func (names *MatchNameCache) AddTo(c *NamedCollection, variable, key, value, previous string, blocks *utils.TextBlocks) string {
	if len(key) > 128 {
		if !sameMatchName(previous, variable, key) {
			previous = variable + ":" + key
		}

		c.Add(previous, value)
		return previous
	}

	for i := range names.entries {
		entry := &names.entries[i]
		if sameMatchName(entry.name, variable, key) {
			c.addKey(entry.folded)
			c.addValue(entry.folded, keyValue{key: entry.name, value: value})
			return entry.name
		}
	}

	entry := &names.entries[names.next]
	names.next = (names.next + 1) % uint8(len(names.entries))
	if blocks == nil {
		entry.name = variable + ":" + key
		c.Add(entry.name, value)
		entry.folded = c.lastLower
		return entry.name
	}

	entry.name = blocks.Join(variable, ":", key)
	entry.folded = entry.name
	if !c.isCaseSensitive {
		entry.folded = blocks.Lower(entry.name)
	}
	c.addKey(entry.folded)
	c.addValue(entry.folded, keyValue{key: entry.name, value: value})
	return entry.name
}

func (c *Map) addValue(key string, aVal keyValue) {
	values := c.data[key]
	switch {
	case cap(values) == 0:
		c.data[key] = c.single(aVal)
	default:
		c.data[key] = append(values, aVal)
	}

	c.totalValues++
	c.totalSize += len(aVal.key) + len(aVal.value)
}

// AddAlias adds value under an extra name. It does not count toward
// TotalValues and is not returned by FindAll.
func (c *Map) AddAlias(key string, value string) {
	aVal := keyValue{key: key, value: value}
	if !c.isCaseSensitive {
		key = utils.ToLower(key)
	}
	if c.aliases == nil {
		c.aliases = map[string][]keyValue{}
	}
	c.aliases[key] = append(c.aliases[key], aVal)
}

// EachRepeated calls f for every key that holds more than one value, with the
// key as first stored and the values in order. Nothing is allocated otherwise.
func (c *Map) EachRepeated(f func(key string, values []string)) {
	for _, data := range c.data {
		if len(data) < 2 {
			continue
		}
		values := make([]string, len(data))
		for i, d := range data {
			values[i] = d.value
		}
		f(data[0].key, values)
	}
}

// Sets the value of a key with the array of strings passed. If the key already exists, it will be overwritten.
func (c *Map) Set(key string, values []string) {
	originalKey := key
	if !c.isCaseSensitive {
		key = utils.ToLower(key)
	}

	c.set(originalKey, key, values)
}

func (c *Map) SetOne(key, value string, blocks *utils.TextBlocks) {
	if blocks == nil || c.isCaseSensitive {
		c.Set(key, []string{value})
		return
	}

	c.set(key, blocks.Lower(key), []string{value})
}

func (c *Map) set(originalKey, key string, values []string) {
	dataSlice, exists := c.data[key]
	if !exists {
		c.insertKey(key)
	}
	oldLen := len(dataSlice)
	for _, old := range dataSlice {
		c.totalSize -= len(old.key) + len(old.value)
	}
	switch {
	case cap(dataSlice) >= len(values):
		dataSlice = dataSlice[:len(values)]
	case len(values) == 1:
		dataSlice = c.single(keyValue{})
	default:
		dataSlice = make([]keyValue, len(values))
	}

	for i, v := range values {
		dataSlice[i] = keyValue{key: originalKey, value: v}
	}
	c.data[key] = dataSlice
	c.totalValues += len(values) - oldLen
	for _, v := range values {
		c.totalSize += len(originalKey) + len(v)
	}
}

// Append stores the first value of key followed by rest, as Set would, but extends
// a buffer kept from the previous Append instead of copying the whole value.
func (c *Map) Append(key, rest string) {
	k := key
	if !c.isCaseSensitive {
		k = utils.ToLower(key)
	}
	cur := ""
	if v := c.data[k]; len(v) > 0 {
		cur = v[0].value
	}
	st := c.appends[k]
	// The buffer is only reused if the stored value is still the string it produced.
	if st == nil || len(st.last) != len(cur) || unsafe.StringData(st.last) != unsafe.StringData(cur) {
		st = &appendBuf{}
		st.b.WriteString(cur)
		if c.appends == nil {
			c.appends = map[string]*appendBuf{}
		}
		c.appends[k] = st
	}
	st.b.WriteString(rest)
	st.last = st.b.String()
	c.Set(key, []string{st.last})
}

// SetIndex sets the value of a key at the specified index. If the key already exists, it will be overwritten.
func (c *Map) SetIndex(key string, index int, value string) {
	originalKey := key
	if !c.isCaseSensitive {
		key = utils.ToLower(key)
	}
	values := c.data[key]
	av := keyValue{key: originalKey, value: value}

	switch {
	case len(values) == 0:
		c.addKey(key)
		c.data[key] = c.single(av)
		c.totalValues++
		c.totalSize += len(av.key) + len(av.value)
	case len(values) <= index:
		c.data[key] = append(c.data[key], av)
		c.totalValues++
		c.totalSize += len(av.key) + len(av.value)
	default:
		old := values[index]
		c.totalSize += len(av.key) + len(av.value) - len(old.key) - len(old.value)
		values[index] = av
	}
}

// Remove removes a key/value from the map.
func (c *Map) Remove(key string) {
	if !c.isCaseSensitive {
		key = utils.ToLower(key)
	}
	if len(c.data) == 0 {
		return
	}
	if _, ok := c.data[key]; !ok {
		return
	}
	c.maxLen = max(c.maxLen, len(c.data))
	c.totalValues -= len(c.data[key])
	for _, old := range c.data[key] {
		c.totalSize -= len(old.key) + len(old.value)
	}
	delete(c.data, key)
	delete(c.aliases, key)
	c.lastKey, c.lastLower = "", ""
	for i, k := range c.keys {
		if k == key {
			c.keys = slices.Delete(c.keys, i, i+1)
			break
		}
	}
}

// addKey records key in insertion order the first time it is seen.
func (c *Map) addKey(key string) {
	if _, ok := c.data[key]; !ok {
		c.insertKey(key)
	}
}

// insertKey records a new key. Most transaction maps never receive a write.
func (c *Map) insertKey(key string) {
	if c.data == nil {
		c.data = make(map[string][]keyValue)
	}
	c.keys = append(c.keys, key)
}

// Name returns the name of the map/collection.
func (c *Map) Name() string {
	return c.variable.Name()
}

// maxRetainedKeys is the key count up to which Reset keeps the Go map for reuse.
const maxRetainedKeys = 128

// Reset removes all key/value pairs from the map.
func (c *Map) Reset() {
	if max(c.maxLen, len(c.data)) > maxRetainedKeys {
		// A grown Go map keeps its table after deletes and every range walks it all.
		c.data = nil
	} else {
		for k := range c.data {
			delete(c.data, k)
		}
	}
	c.maxLen = 0
	clear(c.aliases)
	switch {
	case cap(c.keys) > maxRetainedKeys:
		c.keys = nil
	default:
		clear(c.keys)
		c.keys = c.keys[:0]
	}

	clear(c.singles)
	c.singles = c.singles[:0]
	c.totalValues = 0
	clear(c.appends)
	c.totalSize = 0
	// A pooled map must not keep the previous request's last key alive.
	c.lastKey, c.lastLower = "", ""
}

// Format updates the passed strings.Builder with the formatted map key/values.
func (c *Map) Format(res *strings.Builder) {
	res.WriteString(c.variable.Name())
	res.WriteString(":\n")
	for _, k := range c.keys {
		v := c.data[k]
		res.WriteString("    ")
		res.WriteString(k)
		res.WriteString(": ")
		for i, vv := range v {
			if i > 0 {
				res.WriteString(",")
			}
			res.WriteString(vv.value)
		}
		res.WriteByte('\n')
	}
}

// String returns a string representation of the map key/values.
func (c *Map) String() string {
	res := strings.Builder{}
	c.Format(&res)
	return res.String()
}

// Len returns the number of distinct keys in the map. A key holding several
// values (via repeated Add calls) is counted once -- use TotalValues to count
// every individual value instead.
func (c *Map) Len() int {
	return len(c.data)
}

// TotalValues returns the total number of individual values across every key
// in the map, unlike Len which only counts distinct keys. O(1): the count is
// maintained incrementally by Add/Set/SetIndex/Remove/Reset rather than
// recomputed here, since checkArgumentLimit calls this once per value added
// and a per-call walk over every distinct key made that quadratic.
func (c *Map) TotalValues() int {
	return c.totalValues
}

// TotalSize returns the summed length of every key and value stored, kept
// incrementally by Add/Set/SetIndex/Remove/Reset.
func (c *Map) TotalSize() int {
	return c.totalSize
}

// keyValue stores the case preserved original key and value
// of the variable
type keyValue struct {
	key   string
	value string
}
