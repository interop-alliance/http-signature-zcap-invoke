import { expect } from 'vitest'

export function shouldBeAnAuthorizedRequest(actualResult: Record<string, any>) {
  expect(actualResult).toBeDefined()
  expect(actualResult).not.toBeNull()
  expect(actualResult).toBeTypeOf('object')
  expect(actualResult.date).toBeDefined()
  expect(actualResult.date).toBeTypeOf('string')
  expect(actualResult.authorization).toBeDefined()
  expect(actualResult.authorization).toBeTypeOf('string')
  expect(actualResult.authorization).toContain('keyId')
  expect(actualResult.authorization).toContain('headers')
  expect(actualResult.authorization).toContain('signature')
  expect(actualResult['capability-invocation']).toBeDefined()
  expect(actualResult['capability-invocation']).toContain('zcap')
}
