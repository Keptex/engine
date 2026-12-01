/**
 * The refusal of a policy at creation and at edit.
 *
 * The engine draws the password one UTF-16 unit at a time from the character
 * classes. A character outside the Basic Multilingual Plane is two units (a
 * surrogate pair): the engine can draw one half without the other, and the
 * password is then not a well-formed string. Such a set of special
 * characters is refused when a policy is created or edited. The derivation
 * itself is not touched: an entry that already has such a policy derives
 * exactly what it derived before.
 */
import { describe, expect, it } from 'vitest'

import {
  DEFAULT_POLICY,
  derivePasswordFromUserKey,
  policyRefusal,
  type PasswordPolicy,
} from '../src/index.js'

const withSpecial = (allowedSpecial: string, extra: Partial<PasswordPolicy> = {}): PasswordPolicy => ({
  ...DEFAULT_POLICY,
  allowedSpecial,
  ...extra,
})

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

describe('policyRefusal', () => {
  it('accepts the default policy and any set of characters of the Basic Multilingual Plane', () => {
    expect(policyRefusal(DEFAULT_POLICY)).toBeNull()
    for (const set of ['', '!', '!@#$%&*-_=+.?', '€£¥', 'éàü', '中文', '\u0000', '퟿', '', '�', '￿']) {
      expect(policyRefusal(withSpecial(set)), JSON.stringify(set)).toBeNull()
    }
  })

  it('refuses a character outside the Basic Multilingual Plane, wherever it stands', () => {
    for (const set of ['😀', '!😀', '😀!', '!@#😀$%', '𝒳', '\u{10000}', '\u{10FFFF}', '👨‍👩‍👧']) {
      expect(policyRefusal(withSpecial(set)), JSON.stringify(set)).toBe('SPECIAL_NOT_BMP')
    }
  })

  it('refuses a lone surrogate, high or low', () => {
    for (const set of ['\uD83D', '\uDE00', '!\uD800', '\uDFFF!', '\uDBFF', '\uDC00', '\uDE00\uD83D']) {
      expect(policyRefusal(withSpecial(set)), JSON.stringify(set)).toBe('SPECIAL_NOT_BMP')
    }
  })

  it('refuses it whether the special class is on or off: the set is what is stored', () => {
    expect(policyRefusal(withSpecial('😀', { special: false }))).toBe('SPECIAL_NOT_BMP')
  })

  it('looks at the allowed special characters only: an excluded character outside the plane changes no password into an ill-formed one', () => {
    expect(policyRefusal({ ...DEFAULT_POLICY, excludedChars: '😀' })).toBeNull()
  })

  it('an entry that already has such a policy is not refused when its policy is not changed', () => {
    const stored = withSpecial('!😀')
    expect(policyRefusal({ ...stored }, stored)).toBeNull()
  })

  it('an edit of such a policy that keeps such a character is refused, whatever else it changes', () => {
    const stored = withSpecial('!😀')
    expect(policyRefusal({ ...stored, length: 30 }, stored)).toBe('SPECIAL_NOT_BMP')
    expect(policyRefusal({ ...stored, allowedSpecial: '!😀?' }, stored)).toBe('SPECIAL_NOT_BMP')
    expect(policyRefusal({ ...stored, excludedChars: 'a' }, stored)).toBe('SPECIAL_NOT_BMP')
    expect(policyRefusal({ ...stored, special: false }, stored)).toBe('SPECIAL_NOT_BMP')
    expect(policyRefusal({ ...stored, uppercase: false }, stored)).toBe('SPECIAL_NOT_BMP')
    expect(policyRefusal({ ...stored, lowercase: false }, stored)).toBe('SPECIAL_NOT_BMP')
    expect(policyRefusal({ ...stored, numbers: false }, stored)).toBe('SPECIAL_NOT_BMP')
  })

  it('an edit that takes the character out is accepted', () => {
    const stored = withSpecial('!😀')
    expect(policyRefusal({ ...stored, allowedSpecial: '!' }, stored)).toBeNull()
  })

  it('a stored policy that is fine does not excuse a new one that is not', () => {
    expect(policyRefusal(withSpecial('😀'), DEFAULT_POLICY)).toBe('SPECIAL_NOT_BMP')
  })
})

describe('allowed special characters that are not a text', () => {
  const notText = (value: unknown): PasswordPolicy => ({ ...DEFAULT_POLICY, allowedSpecial: value as string })

  it('are refused, whatever they are: the engine would index them like a text', () => {
    for (const value of [['😀'], ['!', '@'], [], { 0: '!' }, 42, true, null, undefined, new String('!@#')]) {
      expect(policyRefusal(notText(value)), JSON.stringify(value)).toBe('SPECIAL_NOT_A_STRING')
    }
  })

  it('an array of ordinary characters is refused too, and so is one equal in content to the stored one', () => {
    expect(policyRefusal(notText(['!', '?']))).toBe('SPECIAL_NOT_A_STRING')
    expect(policyRefusal(notText(['!']), notText(['!']))).toBe('SPECIAL_NOT_A_STRING')
  })

  it('a policy that is not an object at all is refused', () => {
    for (const value of [null, undefined, 'policy', 7]) {
      expect(policyRefusal(value as unknown as PasswordPolicy), String(value)).toBe('SPECIAL_NOT_A_STRING')
    }
  })

  it('an array of one emoji, the hole this closes, would derive: it is stored nowhere any more', async () => {
    const userKey = Uint8Array.from({ length: 64 }, (_, i) => i)
    const policy = notText(['😀'])
    // The engine takes it (it is not touched): the refusal is at creation and at edit.
    await expect(
      derivePasswordFromUserKey(userKey, { service: 'example.com', username: 'user', counter: 1, policy }),
    ).resolves.toBeTruthy()
    expect(policyRefusal(policy)).not.toBeNull()
  })
})

describe('why: what the engine gives for such a set, and that it still gives it', () => {
  const userKey = Uint8Array.from({ length: 64 }, (_, i) => (i * 13 + 5) & 0xff)

  it('a password drawn from a set with one character outside the plane can hold half of it', async () => {
    const policy = withSpecial('😀', { uppercase: false, lowercase: false, numbers: false, length: 12 })
    let illFormed = 0
    for (let counter = 1; counter <= 20; counter++) {
      const { password } = await derivePasswordFromUserKey(userKey, {
        service: 'example.com',
        username: 'user',
        counter,
        policy,
      })
      if (LONE_SURROGATE.test(password)) illFormed++
    }
    expect(illFormed).toBeGreaterThan(0)
  })

  it('the derivation is not touched: an existing entry with such a policy derives, and derives the same thing twice', async () => {
    const policy = withSpecial('!😀')
    const options = { service: 'example.com', username: 'user', counter: 1, policy }
    const first = await derivePasswordFromUserKey(userKey, options)
    const second = await derivePasswordFromUserKey(userKey, options)
    expect(first.password).toBe(second.password)
    expect(first.password.length).toBe(policy.length)
  })
})

describe('the order of the judgement: an object, then identity, then the text', () => {
  const legacy = { length: 21, uppercase: true, lowercase: true, numbers: true, special: false, excludedChars: '' } as unknown as PasswordPolicy

  it('an entry whose stored policy has no allowed special characters at all can be saved again unchanged', () => {
    expect(policyRefusal({ ...legacy }, legacy)).toBeNull()
  })

  it('the same policy without a stored one, or changed in anything, is judged on its text and refused', () => {
    expect(policyRefusal({ ...legacy })).toBe('SPECIAL_NOT_A_STRING')
    expect(policyRefusal({ ...legacy, length: 30 }, legacy)).toBe('SPECIAL_NOT_A_STRING')
  })

  it('what is not an object is refused before anything is compared, whatever is stored', () => {
    for (const value of [5, 'policy', null, undefined, true]) {
      expect(policyRefusal(value as unknown as PasswordPolicy, value as unknown as PasswordPolicy), String(value)).toBe(
        'SPECIAL_NOT_A_STRING',
      )
      expect(policyRefusal(value as unknown as PasswordPolicy, DEFAULT_POLICY), String(value)).toBe('SPECIAL_NOT_A_STRING')
    }
  })

  it('a stored policy that is not an object excuses nothing', () => {
    expect(policyRefusal({ ...DEFAULT_POLICY, allowedSpecial: '😀' }, 5 as unknown as PasswordPolicy)).toBe('SPECIAL_NOT_BMP')
    expect(policyRefusal(DEFAULT_POLICY, null as unknown as PasswordPolicy)).toBeNull()
  })
})
