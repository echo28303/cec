package main

// S07-H01 uses the existing private signing journal only as a completion fence.
// The authenticated application state and verified terminal block own the halt;
// a fence never asserts that application Commit or engine Save has completed.
import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"

	abcicli "github.com/cometbft/cometbft/abci/client"
	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/proxy"
)

const terminalReason = "HALTED_NO_ELIGIBLE_VALIDATORS"

type terminalFence struct {
	Height      int64  `json:"height"`
	BlockHash   string `json:"block_hash"`
	AppHash     string `json:"app_hash"`
	Context     string `json:"context"`
	Reason      string `json:"reason"`
	NativeState string `json:"native_state_sha256"`
}

func (g *guard) validateTerminalFence(f terminalFence) error {
	_, height, _, _, err := stateFields(g.expectedState)
	if err != nil || g.bound == nil || g.pending != nil || f.Height < 1 || height > f.Height ||
		!lowerHex(f.BlockHash, 32) || !lowerHex(f.AppHash, 32) || f.Context != g.bound.CECConfigHash ||
		f.Reason != terminalReason || f.NativeState != sha(g.expectedState) {
		return errors.New("terminal completion fence context refused")
	}
	return nil
}

func (g *guard) terminalRequest(height int64, block []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.halted {
		return errors.New("terminal completion guard unavailable")
	}
	if f := g.terminalFence; f != nil && (height != f.Height || hex.EncodeToString(block) != f.BlockHash) {
		return errors.New("application execution beyond terminal block refused")
	}
	if a := g.operational; a != nil {
		// The app's live inspector needs Comet RPC. A mismatched persisted
		// floor must not turn NewNode's handshake into pre-RPC replay.
		if a.state == nil || a.blocks == nil {
			return errors.New("operational pre-RPC FinalizeBlock replay refused")
		}
		if height < 1 || height > operationalMaxHeight || len(block) != 32 {
			return errors.New("operational finalization context refused")
		}
		if height > a.closedThrough {
			a.closedThrough = height
		}
	}
	return nil
}

func terminalEvent(request *abci.RequestFinalizeBlock, response *abci.ResponseFinalizeBlock, context string) (*terminalFence, error) {
	var found *terminalFence
	for _, event := range response.Events {
		if event.Type != "cec.terminal" {
			continue
		}
		if found != nil || len(event.Attributes) != 5 {
			return nil, errors.New("terminal event multiplicity refused")
		}
		values := make(map[string]string, 5)
		for _, attribute := range event.Attributes {
			if _, exists := values[attribute.Key]; exists {
				return nil, errors.New("duplicate terminal event attribute")
			}
			values[attribute.Key] = attribute.Value
		}
		height, err := strconv.ParseInt(values["height"], 10, 64)
		if err != nil || height < 1 || strconv.FormatInt(height, 10) != values["height"] || height != request.Height ||
			len(request.Hash) != 32 || values["block_hash"] != hex.EncodeToString(request.Hash) ||
			len(response.AppHash) != 32 || values["app_hash"] != hex.EncodeToString(response.AppHash) ||
			values["context"] != context || values["reason"] != terminalReason || len(response.ValidatorUpdates) != 0 {
			return nil, errors.New("terminal event request/result binding refused")
		}
		found = &terminalFence{Height: height, BlockHash: values["block_hash"], AppHash: values["app_hash"], Context: context, Reason: terminalReason}
	}
	return found, nil
}

func (g *guard) fenceTerminal(request *abci.RequestFinalizeBlock, response *abci.ResponseFinalizeBlock) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.halted || g.bound == nil || g.pending != nil {
		return errors.New("terminal completion guard unavailable")
	}
	f, err := terminalEvent(request, response, g.bound.CECConfigHash)
	if err != nil {
		g.halted = true
		return err
	}
	if f == nil {
		if g.terminalFence != nil {
			g.halted = true
			return errors.New("terminal retry omitted completion fence")
		}
		return nil
	}
	if !g.terminalProfile {
		g.halted = true
		return errors.New("terminal completion outside S07 refused")
	}
	f.NativeState = sha(g.expectedState)
	if err = g.validateTerminalFence(*f); err != nil {
		g.halted = true
		return err
	}
	if g.terminalFence != nil {
		if *g.terminalFence != *f {
			g.halted = true
			return errors.New("terminal completion retry changed")
		}
		return nil
	}
	if err = g.currentState(); err != nil {
		g.halted = true
		return err
	}
	if _, err = g.journal.append("TERMINAL_FENCE", *f, "terminal_fence"); err != nil {
		g.halted = true
		return err
	}
	g.terminalFence = f
	return nil
}

type terminalClientCreator struct {
	proxy.ClientCreator
	guard *guard
}

func (c terminalClientCreator) NewABCIClient() (abcicli.Client, error) {
	client, err := c.ClientCreator.NewABCIClient()
	if err != nil {
		return nil, err
	}
	return &terminalClient{Client: client, guard: c.guard}, nil
}

type terminalClient struct {
	abcicli.Client
	guard *guard
}

func (c *terminalClient) FinalizeBlock(ctx context.Context, request *abci.RequestFinalizeBlock) (*abci.ResponseFinalizeBlock, error) {
	if request == nil {
		return nil, errors.New("missing terminal execution request")
	}
	if err := c.guard.terminalRequest(request.Height, request.Hash); err != nil {
		return nil, err
	}
	response, err := c.Client.FinalizeBlock(ctx, request)
	if err != nil || response == nil {
		if err == nil {
			err = errors.New("missing terminal execution result")
		}
		return nil, err
	}
	// Pinned Comet cannot enter H+1 until this synchronous call has returned,
	// app Commit has returned, and engine state Save has completed. The same
	// mutex serializes this fsynced fence with every private signing call.
	if err = c.guard.fenceTerminal(request, response); err != nil {
		return nil, err
	}
	return response, nil
}

func (c *terminalClient) PrepareProposal(ctx context.Context, request *abci.RequestPrepareProposal) (*abci.ResponsePrepareProposal, error) {
	if request == nil {
		return nil, errors.New("missing proposal request")
	}
	c.guard.mu.Lock()
	fenced := c.guard.terminalFence != nil || c.guard.halted || c.guard.closed
	c.guard.mu.Unlock()
	if fenced {
		return &abci.ResponsePrepareProposal{}, nil
	}
	return c.Client.PrepareProposal(ctx, request)
}

func (c *terminalClient) ProcessProposal(ctx context.Context, request *abci.RequestProcessProposal) (*abci.ResponseProcessProposal, error) {
	if request == nil {
		return nil, errors.New("missing proposal request")
	}
	c.guard.mu.Lock()
	fenced := c.guard.terminalFence != nil || c.guard.halted || c.guard.closed
	c.guard.mu.Unlock()
	if fenced {
		return &abci.ResponseProcessProposal{Status: abci.ResponseProcessProposal_REJECT}, nil
	}
	return c.Client.ProcessProposal(ctx, request)
}
