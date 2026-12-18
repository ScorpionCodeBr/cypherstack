/**
 * Offering an imported work file to the node — counted, never
 * assumed.
 *
 * This used to publish every text through the public node door
 * and discard the result, then announce everything imported.
 * The public door answers "stored" even for a valid text its
 * anti-spam quota silently drops (deliberately, so nobody can
 * probe a node), so restoring sixty of your own texts kept
 * twenty in the node and left forty living only in this
 * browser's bounded cache — not syncing anywhere, evictable —
 * under a message saying all sixty were in. Restoring your own
 * work is exactly what the backup exists for.
 *
 * Two doors, one honest count:
 *
 * - This program's own origin (the installed app): the app's
 *   import door, `POST /app/import-item` with header
 *   `X-CypherStack-App: 1` and `{ kind, document }`, where the
 *   document is the exact signed post or envelope the public
 *   door would have taken. It answers the truth the public door
 *   must not: 200 `{ status: "new" | "present" | "refused" }`,
 *   400 for an invalid document, 413 for one too large. It is
 *   the person's own machine restoring the person's own file,
 *   so the public anti-spam quota is not the gate here — the
 *   backend still verifies every signature itself.
 * - Any other node, or an own origin with no app backend (a
 *   static copy answers 404/405, or serves its index page where
 *   the door would be): the public publish door, with the
 *   read-back confirmation counted item by item. A quota there
 *   may keep only some texts; the count says which happened.
 *
 * Either way the caller learns how many of how many the node
 * actually holds, how many were already there (app door only —
 * a public read-back cannot tell new from already-held), and
 * how many were not kept, and must say so in plain words. A
 * text the node did not keep stays in this browser's cache
 * only: readable here, syncing nowhere.
 *
 * The ".js" import suffixes are deliberate, as in lib/api.ts, so
 * a Node harness can compile and run this module as-is.
 */

import { mapWithConcurrency, type NodeClient } from './api.js'
import type { Post } from './crypto.js'
import type { EncryptedPost } from './encrypted.js'

export interface WorkImportOutcome {
  /** Texts offered: open posts plus locked envelopes. */
  total: number
  /** Texts the node provably holds now (new plus already there,
   *  or read back confirmed through the public door). */
  kept: number
  /** Of the kept, how many the node already had. Only the app
   *  door can say; the public door leaves this 0, meaning
   *  "unknown", never "none were there". */
  alreadyPresent: number
  /** Texts the node refused, or never confirmed holding:
   *  refused, invalid, too large, quota-dropped, or no answer.
   *  `kept + notKept` is always `total`. */
  notKept: number
  /** True when the app's own import door took the file; false
   *  for the public publish door (another node, or no backend). */
  viaApp: boolean
}

type ImportItem =
  | { kind: 'post'; document: Post }
  | { kind: 'encrypted'; document: EncryptedPost }

/** One item through the app door: its status, 'absent' when this
 *  origin has no such door (404/405, or a static host serving
 *  something that is not the door's answer), or 'failed' when
 *  the door exists but did not keep this item — refused as
 *  invalid (400) or too large (413), a server problem, or no
 *  answer at all. 'failed' never counts as kept: an answer lost
 *  on the way back may mean the text landed, but nobody proved
 *  it, and importing the file again is safe and will say
 *  "already there". */
async function postImportItem(
  item: ImportItem,
): Promise<'new' | 'present' | 'refused' | 'absent' | 'failed'> {
  let res: Response
  try {
    res = await fetch('/app/import-item', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CypherStack-App': '1',
      },
      body: JSON.stringify({ kind: item.kind, document: item.document }),
    })
  } catch {
    return 'failed'
  }
  if (res.status === 404 || res.status === 405) return 'absent'
  if (!res.ok) return 'failed'
  const data: unknown = await res.json().catch(() => null)
  const status =
    typeof data === 'object' && data !== null
      ? (data as Record<string, unknown>).status
      : undefined
  // A 200 that is not the door's answer is a static host serving
  // its index page for every path — no backend here.
  return status === 'new' || status === 'present' || status === 'refused'
    ? status
    : 'absent'
}

/** Items in flight at once during an import. Four keeps a large
 *  restore moving without hammering the node that is verifying
 *  a signature per text; the counts stay exact whatever order
 *  the answers land in. */
export const IMPORT_CONCURRENCY = 4

/**
 * Offer every text to the node and count what it actually kept.
 * `ownOrigin` says the effective node is this page's own origin
 * (lib/api.ts `isOwnOriginNode`); only then is the app door
 * tried, and only its first item decides: no door there means
 * the whole file goes through the public publish door instead,
 * first item included, so nothing is offered twice or skipped.
 * `onProgress` hears (done, total) as items settle, for a plain
 * "importing X of Y" while a large file works.
 */
export async function sendWorkImport(
  client: NodeClient,
  posts: Post[],
  locked: EncryptedPost[],
  options: {
    ownOrigin: boolean
    onProgress?: (done: number, total: number) => void
  },
): Promise<WorkImportOutcome> {
  const items: ImportItem[] = [
    ...posts.map((document): ImportItem => ({ kind: 'post', document })),
    ...locked.map(
      (document): ImportItem => ({ kind: 'encrypted', document }),
    ),
  ]
  const total = items.length
  let done = 0
  const settled = () => options.onProgress?.(++done, total)

  if (options.ownOrigin && total > 0) {
    const first = await postImportItem(items[0])
    if (first !== 'absent') {
      settled()
      const rest = await mapWithConcurrency(
        items.slice(1),
        IMPORT_CONCURRENCY,
        async (item) => {
          const status = await postImportItem(item)
          settled()
          // The door answered the first item, so it exists; an
          // 'absent' now is a backend that stopped answering
          // properly mid-file — that item was not kept, and
          // re-offering the rest through the public quota door
          // would only muddy the count.
          return status === 'absent' ? 'failed' : status
        },
      )
      const statuses = [first, ...rest]
      const alreadyPresent = statuses.filter((s) => s === 'present').length
      const kept =
        alreadyPresent + statuses.filter((s) => s === 'new').length
      return { total, kept, alreadyPresent, notKept: total - kept, viaApp: true }
    }
    // No app backend at this origin: fall through to the public
    // door with the whole file, progress not yet started.
  }

  const confirmed = await mapWithConcurrency(
    items,
    IMPORT_CONCURRENCY,
    async (item) => {
      const result =
        item.kind === 'post'
          ? await client.publish(item.document).catch(() => null)
          : await client.publishEncrypted(item.document).catch(() => null)
      settled()
      return result?.confirmed === true
    },
  )
  const kept = confirmed.filter(Boolean).length
  return { total, kept, alreadyPresent: 0, notKept: total - kept, viaApp: false }
}
