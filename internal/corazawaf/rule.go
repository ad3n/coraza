// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"fmt"
	"regexp"
	"strconv"
	"sync"
	"unsafe"

	"github.com/ad3n/coraza/v3/debuglog"
	"github.com/ad3n/coraza/v3/experimental/plugins/macro"
	"github.com/ad3n/coraza/v3/experimental/plugins/plugintypes"
	"github.com/ad3n/coraza/v3/internal/corazarules"
	utils "github.com/ad3n/coraza/v3/internal/strings"
	"github.com/ad3n/coraza/v3/internal/transformations"
	"github.com/ad3n/coraza/v3/types"
	"github.com/ad3n/coraza/v3/types/variables"
)

type previousExpander interface {
	ExpandWithPrevious(plugintypes.TransactionState, string, *utils.TextBlocks) string
}

type firstMatch struct {
	list [1]types.MatchData
	data corazarules.MatchData
}

// ruleActionParams is used as a wrapper to store the action name
// and parameters, basically for logging purposes.
type ruleActionParams struct {
	// The name of the action, used for logging
	Name string

	// The action to be executed
	Function plugintypes.Action
}

// Operator is a container for an operator,
type ruleOperatorParams struct {
	// Operator to be used
	Operator plugintypes.Operator

	// Function name (ex @rx)
	Function string
	// Data to initialize the operator
	Data string
	// If true, rule will match if op.Evaluate returns false
	Negation bool
	// Set when the operator wants to know the variable the value was read from.
	variableOperator variableOperator
}

// variableOperator is implemented by operators whose result depends on the variable
// they inspect (for example @restpath).
type variableOperator interface {
	EvaluateVariable(tx plugintypes.TransactionState, variable variables.RuleVariable, value string) bool
}

type ruleVariableException struct {
	// The string key for the variable that is going to be requested
	// If KeyRx is not nil, KeyStr is ignored
	KeyStr string

	// The key for the variable that is going to be requested
	// If nil, KeyStr is going to be used
	KeyRx *regexp.Regexp
}

// RuleVariable is compiled during runtime by transactions
// to get values from the transaction's variables
// It supports xml, regex, exceptions and many more features
type ruleVariableParams struct {
	// The key for the variable that is going to be requested
	// If nil, KeyStr is going to be used
	KeyRx *regexp.Regexp

	// The string key for the variable that is going to be requested
	// If KeyRx is not nil, KeyStr is ignored
	KeyStr string

	// A slice of key exceptions
	Exceptions []ruleVariableException

	// If true, the count of results will be returned
	Count bool

	// The VARIABLE that will be requested
	Variable variables.RuleVariable

	// The variable the rule was written with when Variable is one half of a split
	// (multiphase build); matches are named after it. Unknown otherwise.
	SplitFrom variables.RuleVariable
}

// writtenVariable returns the variable as the rule author wrote it, resolving
// through the split (ARGS/ARGS_NAMES) when Variable is one half of it.
func (v ruleVariableParams) writtenVariable() variables.RuleVariable {
	if v.SplitFrom != variables.Unknown {
		return v.SplitFrom
	}
	return v.Variable
}

// Rule is used to test a Transaction against certain operators
// and execute actions
type Rule struct {
	corazarules.RuleMetadata
	// Contains a list of variables that will be compiled
	// by a transaction
	variables []ruleVariableParams

	// Contains a pointer to the operator struct used
	// SecActions and SecMark can have nil Operators
	operator *ruleOperatorParams

	// List of transformations to be evaluated
	// In the future, transformations might be run by the
	// action itself, not sure yet
	transformations []transformations.Step

	transformationsID int
	// transformationPrefixIDs holds the chain ID at each step of the transformation chain.
	// transformationPrefixIDs[i] is the ID representing transformations [0..i].
	// This enables prefix-based caching: rules sharing a common transformation prefix
	// can reuse cached intermediate results instead of recomputing from scratch.
	transformationPrefixIDs []int

	// Slice of initialized actions to be evaluated during
	// the rule evaluation process
	actions []ruleActionParams

	// Capture is used by the transaction to tell the operator
	// to capture variables on TX:0-9
	Capture bool

	// Contains the child rule to chain, nil if there are no chains
	Chain *Rule

	// DisruptiveStatus is the status that will be set to interruptions
	// by disruptive rules
	DisruptiveStatus int

	// Message text to be macro expanded and logged
	// In future versions we might use a special type of string that
	// supports cached macro expansions. For performance
	Msg macro.Macro

	// Rule logdata
	LogData macro.Macro

	// If true, triggering this rule write to the error log
	Log bool

	// If true, triggering this rule write to the audit log
	Audit bool

	// If true, the transformations will be multi matched
	MultiMatch bool

	HasChain bool

	// inferredPhases is the inferred phases the rule is relevant for
	// based on the processed variables.
	// Multiphase specific field
	inferredPhases

	// chainMinPhase is the minimum phase among all chain variables.
	// We do not eagerly evaluate variables in multiphase evaluation
	// if they would be earlier than chained rules as they could never
	// match.
	chainMinPhase types.RulePhase

	// macroMinPhase is the latest phase in which the variables read by the
	// macros of the rule are ready. Multiphase specific field.
	macroMinPhase types.RulePhase

	// chainPhase is the phase the chain is defined for, set on chained rules (their Phase_ is 0).
	// Multiphase specific field
	chainPhase types.RulePhase

	// chainedRules containing rules with just PhaseUnknown variables, may potentially
	// be anticipated. This boolean ensures that it happens
	withPhaseUnknownVariable bool

	// phaseBound is true when an action acts relative to the phase it runs in
	// (allow, skip, skipAfter). With multiphase evaluation such a rule runs only
	// in its own phase.
	phaseBound bool

	memoizer plugintypes.Memoizer
}

func (r *Rule) ParentID() int {
	return r.ParentID_
}

func (r *Rule) Status() int {
	return r.DisruptiveStatus
}

const chainLevelZero = 0

// Evaluate will evaluate the current rule for the indicated transaction
// If the operator matches, actions will be evaluated, and it will return
// the matched variables, keys and values (MatchData)
func (r *Rule) Evaluate(phase types.RulePhase, tx plugintypes.TransactionState, cache map[transformationKey]transformationValue) {
	// collectiveMatchedValues lives across recursive calls of doEvaluate
	var collectiveMatchedValues multiphaseMatches

	transaction := tx.(*Transaction)
	logger := transaction.debugLogger

	if !isSilentLogger(logger) && logger.Debug().IsEnabled() {
		if r.ID_ == noID {
			logger = logger.With(debuglog.Str("rule_ref", fmt.Sprintf("%s#L%d", r.File_, r.Line_)))
		} else {
			logger = logger.With(debuglog.Int("rule_id", r.ID_))
		}
	}

	r.doEvaluate(logger, phase, transaction, &collectiveMatchedValues, chainLevelZero, cache)
}

func (tx *Transaction) nextMatch(matches []types.MatchData, fields int) (*corazarules.MatchData, []types.MatchData) {
	if len(matches) == 0 {
		if tx.matchSlots == nil {
			if tx.matches.singleFirst == nil {
				tx.matches.singleFirst = new([1]firstMatch)
			}
			tx.matchSlots = tx.matches.singleFirst[:]
		} else if len(tx.matchSlots) == 0 {
			tx.matchSlots = tx.matches.first.next()[:]
		}
		first := &tx.matchSlots[0]
		tx.matchSlots = tx.matchSlots[1:]
		return &first.data, first.list[:0]
	}

	if len(matches) == 1 && cap(matches) == 1 {
		matches = tx.growMatches(matches, min(max(fields, 2), 8))
	}

	if len(tx.matches.freeExtra) == 0 {
		tx.matches.freeExtra = tx.matches.extra.next()[:]
	}
	data := &tx.matches.freeExtra[0]
	tx.matches.freeExtra = tx.matches.freeExtra[1:]
	return data, matches
}

// Clip the returned slice so appending a later chain link cannot consume
// another result's storage.
func (tx *Transaction) growMatches(matches []types.MatchData, size int) []types.MatchData {
	var more []types.MatchData
	if tx.matches.lists.used < len(tx.matches.lists.pages) {
		more = tx.matches.lists.next()[:size:size]
	} else {
		more = make([]types.MatchData, size)
	}
	copy(more, matches)
	return more[:len(matches)]
}

const noID = 0

func (r *Rule) doEvaluate(logger debuglog.Logger, phase types.RulePhase, tx *Transaction, collectiveMatchedValues *multiphaseMatches, chainLevel int, cache map[transformationKey]transformationValue) []types.MatchData {
	tx.Capture = r.Capture

	var matchedValues []types.MatchData
	// we log if we are the parent rule
	silent := isSilentLogger(logger)
	if !silent {
		logger.Debug().Msg("Evaluating rule")
		defer logger.Debug().Msg("Finished rule evaluation")
	}

	ruleCol := &tx.variables.rule
	ruleCol.SetIndex("id", 0, r.LogID())
	r.expandRuleMessages(tx)
	ruleCol.SetIndex("rev", 0, r.Rev_)
	// RULE:severity is the number, absent without a severity action; a chain keeps its starter's value.
	// The chain level tells the starter from its chained rules; ParentID_ is noID for the
	// chained rules of a starter without an id too.
	if chainLevel == chainLevelZero {
		if r.Severity_ != types.RuleSeverityUnset {
			ruleCol.SetIndex("severity", 0, strconv.Itoa(r.Severity_.Int()))
		} else {
			ruleCol.Remove("severity")
		}
	}
	// SecMark and SecAction uses nil operator
	if r.operator == nil {
		logger.Debug().Msg("Forcing rule to match")
		if r.SecMark_ != "" && r.Chain == nil && len(r.actions) == 0 && r.Msg == nil && r.LogData == nil && chainLevel == chainLevelZero {
			return nil
		}

		md, list := tx.nextMatch(nil, 1)
		matchedValues = list
		if chainLevel != chainLevelZero || r.MultiMatch {
			// In order to support Msg and LogData for inner rules, we need to expand them now
			if r.Msg != nil {
				md.Message_ = tx.expandLogText("msg", r.Msg)
			}
			if r.LogData != nil {
				md.Data_ = tx.expandLogText("logdata", r.LogData)
			}
		}
		matchedValues = append(matchedValues, md)
		if multiphaseEvaluation {
			collectiveMatchedValues.values = append(collectiveMatchedValues.values, md)
		}
		r.matchVariable(tx, md)
	} else {
		fieldValues := tx.ruleFieldValues
		tx.ruleFieldValues = nil

		// Chain children carry ID_ == noID; ctl:ruleRemoveTarget* stores exceptions
		// under the parent's ID, so chain children must look up via ParentID_.
		rid := r.ID_
		if rid == noID {
			rid = r.ParentID_
		}
		ecol := tx.ruleRemoveTargetByID[rid]
		for _, v := range r.variables {
			if multiphaseEvaluation && multiphaseSkipVariable(tx, r, v.Variable, phase, chainLevel != chainLevelZero) {
				continue
			}

			fieldValues = tx.readRuleFieldValues(fieldValues, v, ecol)

			vLog := logger
			if !silent {
				if logger.Debug().IsEnabled() {
					vLog = logger.With(debuglog.Str("variable", v.Variable.Name()))
				}
				vLog.Debug().Msg("Expanding arguments for rule")
			}
			if len(fieldValues) == 0 {
				continue
			}

			useCache := transformationCacheable(v)
			var blocks *utils.TextBlocks
			if len(tx.matchedRules) >= matchBatchThreshold {
				blocks = &tx.variables.transformText
			}
			var scratch [4]string
			args := scratch[:1]
			var errs []error
			var argsLen int
			for _, arg := range fieldValues {
				switch {
				case r.MultiMatch:
					var decoded *transformations.PhaseCache
					if useCache {
						decoded = &tx.variables.phaseCache
					}
					args, errs = r.executeTransformationsMultimatch(args[:0], arg.Value, blocks, decoded)
					argsLen = len(args)
				case useCache:
					args[0], errs = r.transformArgBudget(arg.Value, cache, &tx.variables.phaseCache.Bytes, blocks)
					argsLen = 1
				default:
					args[0], errs = r.executeTransformations(arg.Value)
					argsLen = 1
				}
				if len(errs) > 0 {
					vWarnLog := vLog.Warn()
					if vWarnLog.IsEnabled() {
						for _, err := range errs {
							vWarnLog = vWarnLog.Err(err)
						}
						vWarnLog.Msg("Error transforming argument for rule")
					}
				}

				// args represents the transformed variables
				for _, carg := range args[:argsLen] {
					var evalLog debuglog.Event
					if !silent {
						evalLog = vLog.
							Debug().
							Str("operator_function", r.operator.Function).
							Str("operator_data", r.operator.Data).
							Str("arg", carg)
					}

					match := r.executeOperator(carg, arg.Variable, tx)
					if match {
						mr, list := tx.nextMatch(matchedValues, len(fieldValues))
						matchedValues = list
						*mr = corazarules.MatchData{
							Variable_:   arg.Variable,
							NameAs_:     v.SplitFrom,
							Key_:        arg.Key,
							Count_:      v.Count,
							Value_:      carg,
							ChainLevel_: chainLevel,
						}
						// Set the txn variables for expansions before usage
						r.matchVariable(tx, mr)

						// Expansion for parent rule of a chain is postponed in order to rely on updated MATCHED_* variables.
						// In all other cases, we want to expand here before continuing the rule evaluation to log the matched data
						// just after the match an not just the last one. It is needed to log more than one variable matched by the same rule.
						// The same logic applies to support Msg and LogData for inner rules. As soon as the inner rule matches, we want to expand and
						// log the matched data.
						if chainLevel != chainLevelZero || !r.HasChain {
							if r.Msg != nil {
								mr.Message_ = tx.expandLogText("msg", r.Msg)
							}
							if r.LogData != nil {
								mr.Data_ = tx.expandLogText("logdata", r.LogData)
							}
						}

						if !multiphaseEvaluation {
							matchedValues = append(matchedValues, mr)
						} else {
							if isMultiphaseDoubleEvaluation(tx, phase, r, collectiveMatchedValues, mr) {
								// This variables chain already matched, let's evaluate the next variable
								continue
							}
							// For multiphase evaluation, the append to matchedValues is delayed after checking that the variable has not already matched
							matchedValues = append(matchedValues, mr)
							// For multiphase evaluation, the non disruptive actions execution is enforced here, after having checked that the rule
							// has not already been matched against the same variables chain. If effectively enforces to skip the execution of non disruptive actions that are
							// part of the last rule of the chain if the evaluated chained variables already matched. This avoids incrementing the CRS anomaly score multiple
							// time from the same variables chain.
							tx.matchVariable(mr)
							if !isMultiphaseMatchedChainValue(tx, phase, r, collectiveMatchedValues, mr) {
								r.expandRuleMessages(tx)
								for _, a := range r.actions {
									if a.Function.Type() == plugintypes.ActionTypeNondisruptive {
										vLog.Debug().Str("action", a.Name).Msg("Evaluating action")
										a.Function.Evaluate(r, tx)
									}
								}
							}
							// Msg and LogData have to be expanded again because actions execution might have changed them
							if r.Msg != nil {
								mr.Message_ = tx.expandLogText("msg", r.Msg)
							}
							if r.LogData != nil {
								mr.Data_ = tx.expandLogText("logdata", r.LogData)
							}
						}

						if !silent {
							evalLog.Msg("Evaluating operator: MATCH")
						}
					} else if !silent {
						evalLog.Msg("Evaluating operator: NO MATCH")
					}
				}
			}
		}
		tx.ruleFieldValues = fieldValues[:0]
	}

	if len(matchedValues) == 0 {
		return matchedValues
	}

	// disruptive actions and rules affecting the rule flow are only evaluated by parent rules
	// also, expansion of Msg and LogData of the parent rule is postponed after the chain evaluation (if any)
	// The chain level tells the parent from its chained rules. ParentID_ does not: it is noID
	// for the chained rules of a parent without an id too.
	if chainLevel == chainLevelZero {
		// we only run the chains for the parent rule
		for nr := r.Chain; nr != nil; {
			// A link that already matched ran ctl:ruleEngine=Off: as in ModSecurity v2, no
			// further link is evaluated, so the chain does not match and its disruptive
			// actions and logging do not run. Off set by the last link still matches.
			if tx.IsRuleEngineOff() {
				logger.Debug().Msg("Skipping remaining chain links because the rule engine is off")
				return nil
			}
			chainLevel++

			nrLogger := logger
			if !silent {
				switch nr.ID_ {
				case noID:
					nrLogger = logger.With(debuglog.Str("chain_rule_ref", fmt.Sprintf("%s#L%d", nr.File_, nr.Line_)))
				default:
					nrLogger = logger.With(debuglog.Int("chain_rule_id", nr.ID_))
				}
			}

			matchedChainValues := nr.doEvaluate(nrLogger, phase, tx, collectiveMatchedValues, chainLevel, cache)
			if len(matchedChainValues) == 0 {
				return matchedChainValues
			}
			if n := len(matchedValues) + len(matchedChainValues); n > cap(matchedValues) && n <= 8 {
				matchedValues = tx.growMatches(matchedValues, 8)
			}
			matchedValues = append(matchedValues, matchedChainValues...)
			nr = nr.Chain
		}

		// Expansion of Msg and LogData is postponed here. It allows to run it only if the whole rule/chain
		// matches and to rely on MATCHED_* variables updated by the chain, not just by the first rule.
		if r.HasChain || r.operator == nil {
			if r.Msg != nil {
				matchedValues[0].(*corazarules.MatchData).Message_ = tx.expandLogText("msg", r.Msg)
			}
			if r.LogData != nil {
				matchedValues[0].(*corazarules.MatchData).Data_ = tx.expandLogText("logdata", r.LogData)
			}
		}

		for _, a := range r.actions {
			// All actions are evaluated independently from the engine being On or in DetectionOnly.
			// The action evaluation is responsible of checking the engine mode and decide if the disruptive action
			// has to be enforced or not. This allows finer control to the actions, such us creating the detectionOnlyInterruption and
			// allowing RelevantOnly audit logs in detection only mode.
			switch a.Function.Type() {
			case plugintypes.ActionTypeFlow:
				logger.Debug().Str("action", a.Name).Int("phase", int(phase)).Msg("Evaluating flow action for rule")
			case plugintypes.ActionTypeDisruptive:
				// The parser enforces that the disruptive action is just one per rule (if more than one, only the last one is kept)
				logger.Debug().Str("action", a.Name).Int("phase", int(phase)).Msg("Executing disruptive action for rule")
			default:
				// Only flow and disruptive actions are supposed to be evaluated here, non disruptive actions
				// are evaluated previously, during the variable matching.
				continue
			}
			a.Function.Evaluate(r, tx)
		}
		if r.SecMark_ == "" {
			// we avoid matching secmarkers. ID_ does not tell them apart: a rule without an id
			// has noID too, and its match has to be recorded like any other.
			tx.MatchRule(r, matchedValues)
		}
	}
	return matchedValues
}

// transformationCacheable reports whether the values of rv are worth sending through
// the transformation cache. This is about usefulness, not safety: a value that is a
// fresh string every time is still keyed correctly (see transformationKey), but its
// entries are never read again. Counts (&VARIABLE) and ARGS_COMBINED_SIZE are a new
// string on every lookup, and setvar keeps replacing TX values mid-phase.
// MATCHED_VAR, MATCHED_VAR_NAME, MATCHED_VARS_NAMES and RULE also change during a
// phase, but rules rarely transform them, so they are left in.
func transformationCacheable(rv ruleVariableParams) bool {
	if rv.Count {
		return false
	}
	switch rv.Variable {
	case variables.TX, variables.ArgsCombinedSize:
		return false
	}
	return true
}

// transformArg runs the rule's transformations on arg through the per-phase cache.
// Callers skip it for variables that are not transformationCacheable.
func (r *Rule) transformArg(arg string, cache map[transformationKey]transformationValue) (string, []error) {
	var spent int
	return r.transformArgBudget(arg, cache, &spent, nil)
}

// transformArgBudget is transformArg with a running count of cached bytes, shared by
// a rule's arguments within a phase so a handful of large values cannot grow the
// cache without bound.
func (r *Rule) transformArgBudget(argValue string, cache map[transformationKey]transformationValue, spent *int, blocks *utils.TextBlocks) (string, []error) {

	if len(r.transformations) == 0 {
		return argValue, nil
	}

	// NOTE: See comment on transformationKey struct to understand this hacky code
	argValuePtr := unsafe.StringData(argValue)
	argValueLen := len(argValue)

	// Search from longest prefix (full chain) backwards for a cache hit.
	// A full unchanged chain needs just one lookup.
	// Typical case: shared prefix cached → start computing from there.
	startIdx := 0
	value := argValue
	var errs []error

	for i := len(r.transformationPrefixIDs) - 1; i >= 0; i-- {
		key := transformationKey{
			argValue:          argValuePtr,
			argValueLen:       argValueLen,
			transformationsID: r.transformationPrefixIDs[i],
		}
		if cache[key.identityGroup()].unchanged&key.identityBit() != 0 {
			if i == len(r.transformationPrefixIDs)-1 {
				return argValue, nil
			}
			startIdx = i + 1
			break
		}
		if cached, ok := cache[key]; ok {
			if i == len(r.transformationPrefixIDs)-1 {
				// Full chain cached — nothing more to compute
				return cached.arg, cached.errs
			}
			value = cached.arg
			// Cap the slice so that the appends below copy it instead of writing
			// into the backing array it shares with other cache entries.
			errs = cached.errs[:len(cached.errs):len(cached.errs)]
			startIdx = i + 1
			break
		}
	}

	// Execute remaining transformations, caching each intermediate step
	// so later rules sharing a prefix can reuse our work.
	prev := value
	for i := startIdx; i < len(r.transformations); i++ {
		v, _, err := r.transformations[i].Apply(value, blocks)
		if err != nil {
			errs = append(errs, err)
		} else {
			value = v
		}

		key := transformationKey{
			argValue:          argValuePtr,
			argValueLen:       argValueLen,
			transformationsID: r.transformationPrefixIDs[i],
		}
		// Charge a full key and value (72 bytes on 64-bit platforms)
		// per prefix, plus the result unless the previous entry owns it.
		cost := 72
		if len(value) != len(prev) || unsafe.StringData(value) != unsafe.StringData(prev) {
			cost += len(value)
		}
		if *spent+cost > transformations.MaxCacheBytes {
			continue
		}
		*spent += cost
		prev = value
		// A changed result of equal length still needs its own entry.
		if len(errs) == 0 && len(value) == argValueLen && unsafe.StringData(value) == argValuePtr {
			group := key.identityGroup()
			entry := cache[group]
			entry.unchanged |= key.identityBit()
			cache[group] = entry
		} else {
			cache[key] = transformationValue{arg: value, errs: errs}
		}
	}

	return value, errs
}

// expandRuleMessages stores the expanded msg and logdata in the RULE collection,
// bounded like the matched rule's own copies so a large MATCHED_VAR is not kept twice.
func (r *Rule) expandRuleMessages(tx *Transaction) {
	ruleCol := &tx.variables.rule
	if r.Msg != nil {
		ruleCol.SetIndex("msg", 0, tx.expandLogText("msg", r.Msg))
	}
	if r.LogData != nil {
		ruleCol.SetIndex("logdata", 0, tx.expandLogText("logdata", r.LogData))
	}
}

// ExpandMacro shares short action results without applying the log text limit.
func (tx *Transaction) ExpandMacro(expr macro.Macro) string {
	if m, ok := expr.(previousExpander); ok {
		return m.ExpandWithPrevious(tx, "", tx.textBlocks())
	}
	return expr.Expand(tx)
}

func (tx *Transaction) expandLogText(key string, expr macro.Macro) string {
	if m, ok := expr.(previousExpander); ok {
		previous, _ := tx.variables.rule.GetFirst(key)
		return corazarules.BoundLogText(m.ExpandWithPrevious(tx, previous, tx.textBlocks()))
	}
	return corazarules.BoundLogText(expr.Expand(tx))
}

func (r *Rule) matchVariable(tx *Transaction, m *corazarules.MatchData) {
	rid := r.ID_
	if rid == noID {
		rid = r.ParentID_
	}
	if m.Variable() != variables.Unknown {
		tx.debugLogger.Debug().
			Int("rule_id", rid).
			Str("variable_name", m.Variable().Name()).
			Str("key", m.Key()).
			Msg("Matching rule")
	}
	// we must match the vars before running the chains

	// We run non-disruptive actions even if there is no chain match
	// if multiphaseEvaluation is true, the non disruptive actions execution is deferred
	// SecActions (r.operator == nil) are always executed
	if !multiphaseEvaluation || r.operator == nil {
		// A rule without an operator has no match to record; MATCHED_* keep the last operator match.
		if r.operator != nil {
			tx.matchVariable(m)
			r.expandRuleMessages(tx)
		}
		for _, a := range r.actions {
			if a.Function.Type() == plugintypes.ActionTypeNondisruptive {
				tx.debugLogger.Debug().Str("action", a.Name).Msg("Evaluating action")
				a.Function.Evaluate(r, tx)
			}
		}
	}
}

// AddAction adds an action to the rule
func (r *Rule) AddAction(name string, action plugintypes.Action) error {
	// TODO add more logic, like one persistent action per rule etc
	r.actions = append(r.actions, ruleActionParams{
		Name:     name,
		Function: action,
	})
	if isPhaseBound(action) {
		r.phaseBound = true
	}
	return nil
}

// phaseBoundAction is implemented by actions that act only within the phase of their rule.
type phaseBoundAction interface {
	PhaseBound() bool
}

func isPhaseBound(a plugintypes.Action) bool {
	pb, ok := a.(phaseBoundAction)
	return ok && pb.PhaseBound()
}

// ClearDisruptiveActions removes all disruptive actions from the rule.
//
// This is used by directives like SecRuleUpdateActionById to clear existing
// disruptive actions before applying new ones, matching ModSecurity behavior
// where updating with a disruptive action replaces the previous one.
func (r *Rule) ClearDisruptiveActions() {
	actionType := plugintypes.ActionTypeDisruptive
	filtered := make([]ruleActionParams, 0, len(r.actions))
	for _, action := range r.actions {
		if action.Function.Type() != actionType {
			filtered = append(filtered, action)
		}
	}
	r.actions = filtered
	r.phaseBound = false
	for _, action := range r.actions {
		if isPhaseBound(action.Function) {
			r.phaseBound = true
		}
	}
}

// hasRegex checks the received key to see if it is between forward slashes.
// if it is, it will return true and the content of the regular expression inside the slashes.
// otherwise it will return false and the same key.
// Delegates to utils.HasRegex which properly handles escaped slashes.
func hasRegex(key string) (bool, string) {
	return utils.HasRegex(key)
}

// caseSensitiveVariable returns true if the variable is case sensitive
func caseSensitiveVariable(v variables.RuleVariable) bool {
	res := false
	switch v {
	case variables.Args, variables.ArgsNames,
		variables.ArgsGet, variables.ArgsPost, variables.ArgsPath,
		variables.ArgsGetNames, variables.ArgsPostNames:
		// These keep key case only when the collections are built case sensitive.
		res = shouldUseCaseSensitiveNamedCollection
	}
	return res
}

// caseSensitiveKeys returns true when the variable's collection compares keys
// case-sensitively, so exclusions must do the same.
func caseSensitiveKeys(v variables.RuleVariable) bool {
	return shouldUseCaseSensitiveNamedCollection && caseSensitiveVariable(v)
}

// foldRegexKey makes a key regex ignore case without editing its text, so escapes like \S keep their meaning.
func foldRegexKey(rx string) string {
	if rx == utils.ToLower(rx) {
		return rx
	}
	return "(?i)" + rx
}

// FoldKeyRegex returns a key regex for v that compares case as v's collection
// does: as written when its keys keep case, ignoring case otherwise.
func FoldKeyRegex(v variables.RuleVariable, rx string) string {
	if caseSensitiveKeys(v) {
		return rx
	}
	return foldRegexKey(rx)
}

// newRuleVariableParams creates a new ruleVariableParams
// knows if a key needs to be lowercased. This probably should not be here,
// but the knowledge of the type of the Map it not here also, so let's start with this.
func newRuleVariableParams(v variables.RuleVariable, key string, re *regexp.Regexp, iscount bool) ruleVariableParams {
	if !caseSensitiveVariable(v) {
		key = utils.ToLower(key)
	}
	return ruleVariableParams{
		Count:      iscount,
		Variable:   v,
		KeyStr:     key,
		KeyRx:      re,
		Exceptions: []ruleVariableException{},
	}
}

// newSplitRuleVariableParams creates the params of one half of a split variable,
// remembering the variable the rule was written with.
func newSplitRuleVariableParams(half, from variables.RuleVariable, key string, re *regexp.Regexp, iscount bool) ruleVariableParams {
	p := newRuleVariableParams(half, key, re, iscount)
	p.SplitFrom = from
	return p
}

// AddVariable adds a variable to the rule
// The key can be a regexp.Regexp, a string or nil, in case of regexp
// it will be used to match the variable, in case of string it will
// be a fixed match, in case of nil it will match everything
func (r *Rule) AddVariable(v variables.RuleVariable, key string, iscount bool) error {
	if r == nil {
		return fmt.Errorf("cannot add a variable to an undefined rule")
	}
	var re *regexp.Regexp
	if isRegex, rx := hasRegex(key); isRegex {
		if !caseSensitiveVariable(v) {
			rx = foldRegexKey(rx)
		}
		rx = utils.KeyRegexExpr(rx)
		if vare, err := r.memoizeDo("regexp:"+dotAllSelector(rx), func() (any, error) { return regexp.Compile(dotAllSelector(rx)) }); err != nil {
			return err
		} else {
			re = vare.(*regexp.Regexp)
		}
	}

	// A count is one number over the whole collection, so it is not split.
	if multiphaseEvaluation && !iscount {
		// Splitting Args variable into ArgsGet, ArgsPost and ArgsPath
		if v == variables.Args {
			r.appendVariable(newSplitRuleVariableParams(variables.ArgsGet, variables.Args, key, re, iscount))
			r.appendVariable(newSplitRuleVariableParams(variables.ArgsPost, variables.Args, key, re, iscount))
			r.appendVariable(newSplitRuleVariableParams(variables.ArgsPath, variables.Args, key, re, iscount))
			return nil
		}
		// Splitting ArgsNames variable into ArgsGetNames and ArgsPostNames
		if v == variables.ArgsNames {
			r.appendVariable(newSplitRuleVariableParams(variables.ArgsGetNames, variables.ArgsNames, key, re, iscount))
			r.appendVariable(newSplitRuleVariableParams(variables.ArgsPostNames, variables.ArgsNames, key, re, iscount))
			return nil
		}
	}
	r.appendVariable(newRuleVariableParams(v, key, re, iscount))
	return nil
}

// appendVariable adds the variable and infers the earliest phase it may be evaluated in,
// so targets added to stored rules (SecRuleUpdateTarget*) are covered too.
func (r *Rule) appendVariable(rv ruleVariableParams) {
	r.variables = append(r.variables, rv)
	if min := minPhase(rv.Variable); min != types.PhaseUnknown {
		r.set(min)
	} else {
		r.withPhaseUnknownVariable = true
	}
}

// dotAllSelector makes "." in a regex key selector match a line feed too, as
// it does for the argument of @rx: argument and header names are attacker
// controlled and may hold a newline, which would otherwise end the match.
func dotAllSelector(rx string) string {
	return "(?s)" + rx
}

// AddVariableNegation adds an exception to a variable
// It passes through if the variable is not used
// It returns an error if the selector is empty,
// or applied on an undefined rule
// for example:
// OK: SecRule ARGS|!ARGS:id "..."
// OK: SecRule !ARGS:id "..."
// ERROR: SecRule !ARGS: "..."
func (r *Rule) AddVariableNegation(v variables.RuleVariable, key string) error {
	var re *regexp.Regexp
	if isRegex, rx := hasRegex(key); isRegex {
		rx = FoldKeyRegex(v, rx)
		rx = utils.KeyRegexExpr(rx)
		if vare, err := r.memoizeDo("regexp:"+dotAllSelector(rx), func() (any, error) { return regexp.Compile(dotAllSelector(rx)) }); err != nil {
			return err
		} else {
			re = vare.(*regexp.Regexp)
		}
	}
	// Prevent sigsev
	if r == nil {
		return fmt.Errorf("cannot create a variable exception for an undefined rule")
	}
	for i, rv := range r.variables {
		if rv.writtenVariable() == v {
			rv.Exceptions = append(rv.Exceptions, ruleVariableException{key, re})
			r.variables[i] = rv
		}
	}
	return nil
}

var transformationIDToName = []string{""}
var transformationNameToID = map[string]int{"": 0}
var transformationIDsLock = sync.Mutex{}

func transformationID(currentID int, transformationName string) int {
	transformationIDsLock.Lock()
	defer transformationIDsLock.Unlock()

	currName := transformationIDToName[currentID]
	nextName := fmt.Sprintf("%s+%s", currName, transformationName)
	if id, ok := transformationNameToID[nextName]; ok {
		return id
	}

	id := len(transformationIDToName)
	transformationIDToName = append(transformationIDToName, nextName)
	transformationNameToID[nextName] = id
	return id
}

// AddTransformation adds a transformation to the rule
// it fails if the transformation cannot be found
func (r *Rule) AddTransformation(name string, t plugintypes.Transformation) error {
	return r.AddTransformationStep(name, transformations.Step{Function: t})
}

func (r *Rule) AddTransformationStep(name string, t transformations.Step) error {
	if t.Function == nil || name == "" {
		return fmt.Errorf("invalid transformation %q not found", name)
	}
	r.transformations = append(r.transformations, t)
	r.transformationsID = transformationID(r.transformationsID, name)
	r.transformationPrefixIDs = append(r.transformationPrefixIDs, r.transformationsID)
	return nil
}

// ClearTransformations clears all the transformations
// it is mostly used by the "none" transformation
func (r *Rule) ClearTransformations() {
	r.transformations = []transformations.Step{}
	r.transformationsID = 0
	r.transformationPrefixIDs = nil
}

// SetOperator sets the operator of the rule
// There can be only one operator per rule
// functionName and params are used for logging
func (r *Rule) SetOperator(operator plugintypes.Operator, functionName string, params string) {
	vo, _ := operator.(variableOperator)
	negation := len(functionName) > 0 && functionName[0] == '!'
	if c, ok := operator.(interface{ CharMatchOnly() }); ok && negation {
		// !@rx negates the character match, not the bytewise retry of @rx.
		c.CharMatchOnly()
	}
	r.operator = &ruleOperatorParams{
		Operator:         operator,
		Function:         functionName,
		Data:             params,
		Negation:         negation,
		variableOperator: vo,
	}
}

func (r *Rule) executeOperator(data string, variable variables.RuleVariable, tx *Transaction) (result bool) {
	if r.operator.variableOperator != nil {
		result = r.operator.variableOperator.EvaluateVariable(tx, variable, data)
	} else {
		result = r.operator.Operator.Evaluate(tx, data)
	}
	if r.operator.Negation {
		result = !result
	}
	return
}

func (r *Rule) executeTransformationsMultimatch(dst []string, value string, blocks *utils.TextBlocks, decoded *transformations.PhaseCache) ([]string, []error) {
	// The original value will be evaluated
	dst = append(dst, value)
	var errs []error
	for _, t := range r.transformations {
		transformedValue, changed, err := t.ApplyMulti(value, blocks, decoded)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		// Every time a transformation generates a new value different from the previous one, the new value is collected to be evaluated
		if changed {
			dst = append(dst, transformedValue)
			value = transformedValue
		}
	}
	return dst, errs
}

func (r *Rule) executeTransformations(value string) (string, []error) {
	var errs []error
	for _, t := range r.transformations {
		v, _, err := t.Function(value)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		value = v
	}
	return value, errs
}

// SetMemoizer sets the memoizer used for caching compiled regexes in variable selectors.
func (r *Rule) SetMemoizer(m plugintypes.Memoizer) {
	r.memoizer = m
}

// Memoizer returns the memoizer used for caching compiled regexes in variable selectors.
func (r *Rule) Memoizer() plugintypes.Memoizer {
	return r.memoizer
}

func (r *Rule) memoizeDo(key string, fn func() (any, error)) (any, error) {
	if r.memoizer != nil {
		return r.memoizer.Do(key, fn)
	}
	return fn()
}

// NewRule returns a new initialized rule
// By default, the rule is set to phase 2
func NewRule() *Rule {
	return &Rule{
		RuleMetadata: corazarules.RuleMetadata{
			Phase_:    2,
			Severity_: types.RuleSeverityUnset,
			Tags_:     []string{},
		},
	}
}
