import { HARDENED } from './config.js'

/**
 * DVWA-style security level, switchable at runtime.
 *
 *   low        the feature shipped, nothing else
 *   medium     one obvious filter was added, and it is the wrong one
 *   high       a real control exists, and it is bypassable
 *   impossible the module is actually safe
 *
 * Every vulnerability ladder in src/modules/ must answer all four.
 */
export const LEVELS = ['low', 'medium', 'high', 'impossible']

let current = LEVELS.includes(String(process.env.SECURITY_LEVEL))
  ? String(process.env.SECURITY_LEVEL)
  : (HARDENED ? 'impossible' : 'low')

export const securityLevel = () => current

export function setSecurityLevel (value) {
  const next = String(value ?? '').toLowerCase()
  if (!LEVELS.includes(next)) return current
  if (next !== current) console.log(`[level] security level set to ${next}`)
  current = next
  return current
}

export const isLevel = (level) => current === level
export const atLeast = (level) => LEVELS.indexOf(current) >= LEVELS.indexOf(level)
export const atMost = (level) => LEVELS.indexOf(current) <= LEVELS.indexOf(level)
