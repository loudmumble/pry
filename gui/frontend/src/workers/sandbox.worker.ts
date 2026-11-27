/**
 * Sandbox for user-written scripts (Bambdas, Intruder payload generators).
 * No window, no Go bindings, no DOM; network and storage APIs are removed
 * before the first script runs. The page terminates this worker when a script
 * does not return in time.
 */
import { handleSandboxRequest, lockDown, type SandboxRequest } from '../utils/sandboxCore'

const scope = self as unknown as {
  onmessage: ((e: { data: SandboxRequest }) => void) | null
  postMessage: (message: unknown) => void
}

// Keep a private reference: user code may overwrite self.postMessage.
const post = scope.postMessage.bind(scope)

lockDown(self)

scope.onmessage = (e) => {
  handleSandboxRequest(e.data, post)
}
