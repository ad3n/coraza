// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"io"
	"strconv"
	"strings"

	"github.com/ad3n/coraza/v3/collection"
	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
	"github.com/ad3n/coraza/v3/internal/collections"
	utils "github.com/ad3n/coraza/v3/internal/strings"
	"github.com/ad3n/coraza/v3/internal/sync"
	urlutil "github.com/ad3n/coraza/v3/internal/url"
)

type formCopy struct {
	body strings.Builder
	buf  [32 * 1024]byte
}

type urlencodedBodyProcessor struct {
	copies sync.Pool
}

func (p *urlencodedBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	state := p.copies.Get().(*formCopy)
	defer func() {
		state.body.Reset()
		clear(state.buf[:])
		p.copies.Put(state)
	}()
	if _, err := io.CopyBuffer(&state.body, reader, state.buf[:]); err != nil {
		return err
	}

	processForm(state.body.String(), v, options, nil)
	return nil
}

// ProcessBuffered bypasses streaming only for built-in form and raw
// processors. Publish an immutable copy before the buffer can be reused.
func ProcessBuffered(p plugintypes.BodyProcessor, data []byte, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions, blocks *utils.TextBlocks) bool {
	switch p.(type) {
	case *urlencodedBodyProcessor, *rawBodyProcessor:
	default:
		return false
	}
	var body string
	if blocks != nil {
		body = blocks.Store(data)
	} else {
		body = string(data)
	}
	if _, ok := p.(*rawBodyProcessor); ok {
		setRequestBody(body, v)
	} else {
		processForm(body, v, options, blocks)
	}
	return true
}

func processForm(b string, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions, blocks *utils.TextBlocks) {
	argsCol := v.ArgsPost()
	truncated := urlutil.WalkForm(b, options.ArgumentLimit, blocks, func(key, value string) {
		argsCol.Add(key, value)
		addPHPAlias(argsCol, key, value)
	})

	if truncated {
		v.ArgumentsLimitReached().(*collections.Single).Set("1")
	}
	setRequestBody(b, v)
}

func setRequestBody(b string, v plugintypes.TransactionVariables) {
	v.RequestBody().(*collections.Single).Set(b)
	// ProcessRequestBody normally set the same length before dispatch.
	length := v.RequestBodyLength().(*collections.Single)
	var buf [20]byte
	digits := strconv.AppendInt(buf[:0], int64(len(b)), 10)
	if length.Get() != string(digits) {
		length.Set(strconv.Itoa(len(b)))
	}
}

// addPHPAlias also files the pair under the name a PHP backend would use.
func addPHPAlias(col collection.Map, key, value string) {
	if alias := urlutil.PHPName(key); alias != "" && alias != key {
		if ac, ok := col.(interface{ AddAlias(key, value string) }); ok {
			ac.AddAlias(alias, value)
		}
	}
}

func (*urlencodedBodyProcessor) ProcessResponse(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	return nil
}

var (
	_ plugintypes.BodyProcessor = &urlencodedBodyProcessor{}
)

func init() {
	p := &urlencodedBodyProcessor{copies: sync.NewPool(func() any { return new(formCopy) })}
	RegisterBodyProcessor("urlencoded", func() plugintypes.BodyProcessor {
		return p
	})
}
