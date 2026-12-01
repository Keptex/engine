/**
 * What is refused of a password policy when it is created or edited.
 *
 * This file does NOT take part in the derivation. `derivePassword` accepts
 * today exactly what it accepted before, and gives the same passwords: an
 * entry that exists keeps its policy and its password. What is here is asked
 * by the surfaces (extension, desktop, mobile) before they store a NEW
 * policy or a CHANGED one.
 *
 * The one refusal: allowed special characters that hold a UTF-16 surrogate,
 * that is, a character outside the Basic Multilingual Plane (an emoji, two
 * units) or a lone surrogate. The engine draws a password one UTF-16 unit at
 * a time; from such a set it can draw one half of a pair without the other,
 * and the password is then not a well-formed string (it cannot be encoded in
 * UTF-8 as it is, so what a site receives is not what was derived).
 */
import type { PasswordPolicy } from './types.js'

/**
 * Why a policy is refused at creation or at edit.
 *
 *   - `SPECIAL_NOT_BMP`: the allowed special characters hold a character
 *     outside the Basic Multilingual Plane, or a lone surrogate.
 *   - `SPECIAL_NOT_A_STRING`: the allowed special characters are not a text
 *     (or the policy is not an object). The engine indexes whatever it is
 *     given: an array `['😀']` derives a password holding the whole emoji as
 *     one "character", and would pass the first rule unseen. A screen never
 *     sends this; a caller of the storage layer could.
 */
export type PolicyRefusal = 'SPECIAL_NOT_BMP' | 'SPECIAL_NOT_A_STRING'

/** True when `text` holds a UTF-16 surrogate unit (U+D800 to U+DFFF), paired or not. */
function holdsSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i)
    if (unit >= 0xd800 && unit <= 0xdfff) return true
  }
  return false
}

function samePolicy(a: PasswordPolicy, b: PasswordPolicy): boolean {
  return (
    a.length === b.length &&
    a.uppercase === b.uppercase &&
    a.lowercase === b.lowercase &&
    a.numbers === b.numbers &&
    a.special === b.special &&
    a.allowedSpecial === b.allowedSpecial &&
    a.excludedChars === b.excludedChars
  )
}

/**
 * The refusal of `policy` as the policy of a new entry, or as the new policy
 * of an entry whose policy is `stored`; null when it is accepted.
 *
 * With `stored`: a policy that is, field for field, the stored one is not an
 * edit and is never refused, so that an entry made before this rule can
 * still be renamed, moved or rotated. Any change to it is an edit, and an
 * edit is judged like a new policy.
 *
 * The set is judged whether the special class is on or off: it is what is
 * stored, and what the class would use the day it is turned on.
 */
export function policyRefusal(policy: PasswordPolicy, stored?: PasswordPolicy): PolicyRefusal | null {
  // In this order. 1: what is not an object is no policy, whatever is
  // stored. 2: a policy that is, field for field, the stored one is not an
  // edit (also for an old entry whose policy has no allowed special
  // characters at all: it can be saved again as it is). Fields are compared
  // with `===`, so two arrays are never "the same". 3: for a new policy or a
  // changed one, the allowed special characters must be a text. 4: without a
  // surrogate.
  if (typeof policy !== 'object' || policy === null) return 'SPECIAL_NOT_A_STRING'
  if (typeof stored === 'object' && stored !== null && samePolicy(policy, stored)) return null
  if (typeof policy.allowedSpecial !== 'string') return 'SPECIAL_NOT_A_STRING'
  return holdsSurrogate(policy.allowedSpecial) ? 'SPECIAL_NOT_BMP' : null
}
