"""Make mocked LLM responses behave like the real network, and make re-mocking work.

Two fixes for `genlayer-test` direct mode:

1. **JSON responses must stay text.** `wasi_mock._handle_llm_request` auto-parses a
   mocked response that happens to be valid JSON into a dict, but the SDK decodes
   `response_format="json"` calls with `_decode_nondet_json`, which requires `ok`
   to be text and parses it itself. Auto-parsing therefore raises
   "invalid nondeterministic response: JSON result is not text" for every contract
   that uses `exec_prompt(..., response_format="json")`.

2. **The last mock should win.** `VMContext._match_llm_mock` (and `_match_web_mock`)
   scan the mock list front to back and return the *first* hit, so registering a new
   mock for the same pattern has no effect: the stale answer keeps matching. Real
   tests need to change the model's answer mid-scenario. Reversing the scan makes
   `mock_llm(pattern, ...)` behave like "the current answer for this pattern".

Import this module before deploying a contract that uses JSON prompts.
"""

import gltest.direct.wasi_mock as _wm
from gltest.direct import MockNotFoundError
from gltest.direct import vm as _vm_mod


def _patch_llm_response_passthrough():
    if getattr(_wm, "_raw_llm_response_patch", False):
        return

    def _handle_llm_request(vm, data):
        prompt = data.get("prompt", "")

        response = vm._match_llm_mock(prompt)
        if response is not None:
            return {"ok": response}  # unchanged text, no json.loads()

        if getattr(vm, "_strict_mock_mode", False):
            registered = [p.pattern for p, _ in vm._llm_mocks]
            raise MockNotFoundError(
                f"[strict] No LLM mock for prompt: {prompt[:100]}...\n"
                f"  Registered: {registered or '(none)'}"
            )

        live_handler = getattr(vm, "_live_llm_handler", None)
        if live_handler is not None:
            return live_handler(data)

        registered = [p.pattern for p, _ in vm._llm_mocks]
        raise MockNotFoundError(
            f"No LLM mock for prompt: {prompt[:100]}...\n"
            f"  Registered: {registered or '(none)'}"
        )

    _wm._handle_llm_request = _handle_llm_request
    _wm._raw_llm_response_patch = True


def _patch_last_mock_wins():
    ctx = _vm_mod.VMContext
    if getattr(ctx, "_last_mock_wins_patch", False):
        return

    original_llm = ctx._match_llm_mock
    original_web = ctx._match_web_mock

    def _match_llm_mock(self, prompt):
        for i in range(len(self._llm_mocks) - 1, -1, -1):
            pattern, response = self._llm_mocks[i]
            if pattern.search(prompt):
                self._llm_mocks_hit.add(i)
                return response
        return None

    def _match_web_mock(self, url, method="GET"):
        for i in range(len(self._web_mocks) - 1, -1, -1):
            pattern, response = self._web_mocks[i]
            if pattern.search(url):
                if response.get("method", "GET") == method:
                    self._web_mocks_hit.add(i)
                    return response
        return None

    _match_llm_mock.__name__ = "match_llm_mock_last_wins"
    _match_web_mock.__name__ = "match_web_mock_last_wins"
    ctx._match_llm_mock = _match_llm_mock
    ctx._match_web_mock = _match_web_mock
    ctx._last_mock_wins_patch = True

    # keep references so linters do not complain about the unused originals
    _ = (original_llm, original_web)


_patch_llm_response_passthrough()
_patch_last_mock_wins()
