/**
 * The embedded app's network panel, client side.
 *
 * Contract with the local backend (same origin as the reader,
 * served by the embedded node):
 *
 *   GET  /app/network -> { enabled, peers: [{ url, last_sync,
 *                          last_error, posts_received }],
 *                          post_count, node_name }
 *   POST /app/network   header `X-CypherStack-App: 1`
 *                       { action: "enable" | "disable" |
 *                         "add_peer" | "remove_peer" |
 *                         "sync_now", url? }
 *                    -> the same status, or 400 { error_code }
 *                       with error_code one of "invalid_url",
 *                       "self_peer", "network_off",
 *                       "unknown_peer", "bad_action".
 *
 * A plain volunteer node, a dev server, or a static copy of the
 * reader has no /app/network: `fetchNetwork` returns null there
 * and the panel simply does not exist in the interface. Nothing
 * here ever turns the network on by itself — off is the default,
 * and enabling is an explicit act in the panel, after the plain
 * warning about the IP address connecting reveals.
 */

export interface NetworkPeer {
  url: string
  last_sync: string | number | null
  last_error: string | null
  posts_received: number
}

export interface NetworkStatus {
  enabled: boolean
  peers: NetworkPeer[]
  post_count: number
  node_name: string
}

export type NetworkAction =
  | 'enable'
  | 'disable'
  | 'add_peer'
  | 'remove_peer'
  | 'sync_now'

export const NETWORK_ERROR_CODES = [
  'invalid_url',
  'self_peer',
  'network_off',
  'unknown_peer',
  'bad_action',
] as const

export type NetworkErrorCode = (typeof NETWORK_ERROR_CODES)[number]

export type NetworkResult =
  | { ok: true; status: NetworkStatus }
  | { ok: false; errorCode: NetworkErrorCode | 'generic' }

function isStatus(value: unknown): value is NetworkStatus {
  if (typeof value !== 'object' || value === null) return false
  const s = value as Record<string, unknown>
  return (
    typeof s.enabled === 'boolean' &&
    Array.isArray(s.peers) &&
    typeof s.post_count === 'number' &&
    s.peers.every(
      (p) =>
        typeof p === 'object' &&
        p !== null &&
        typeof (p as Record<string, unknown>).url === 'string',
    )
  )
}

function normalize(value: NetworkStatus): NetworkStatus {
  return {
    enabled: value.enabled,
    post_count: value.post_count,
    node_name: typeof value.node_name === 'string' ? value.node_name : '',
    peers: value.peers.map((p) => ({
      url: p.url,
      last_sync:
        typeof p.last_sync === 'string' || typeof p.last_sync === 'number'
          ? p.last_sync
          : null,
      last_error: typeof p.last_error === 'string' && p.last_error ? p.last_error : null,
      posts_received:
        typeof p.posts_received === 'number' ? p.posts_received : 0,
    })),
  }
}

/** The panel status, or null when this origin has no app backend
 *  (dev server, remote node, static copy) — the panel hides. */
export async function fetchNetwork(): Promise<NetworkStatus | null> {
  try {
    const res = await fetch('/app/network', {
      headers: { Accept: 'application/json' },
    })
    if (!res.ok) return null
    const data: unknown = await res.json()
    return isStatus(data) ? normalize(data) : null
  } catch {
    return null
  }
}

export async function postNetwork(
  action: NetworkAction,
  url?: string,
): Promise<NetworkResult> {
  let res: Response
  try {
    res = await fetch('/app/network', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CypherStack-App': '1',
      },
      body: JSON.stringify(url === undefined ? { action } : { action, url }),
    })
  } catch {
    return { ok: false, errorCode: 'generic' }
  }
  const data: unknown = await res.json().catch(() => null)
  if (res.ok && isStatus(data)) return { ok: true, status: normalize(data) }
  const code =
    typeof data === 'object' && data !== null
      ? (data as Record<string, unknown>).error_code
      : undefined
  return {
    ok: false,
    errorCode: (NETWORK_ERROR_CODES as readonly string[]).includes(
      code as string,
    )
      ? (code as NetworkErrorCode)
      : 'generic',
  }
}
