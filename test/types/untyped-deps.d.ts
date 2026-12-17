declare module 'security-context' {
  export const constants: { SECURITY_CONTEXT_V2_URL: string }
}

declare module 'ed25519-signature-2020-context' {
  export function documentLoader(url: string): Promise<{
    contextUrl: string | null
    documentUrl: string
    document: unknown
  }>
}
