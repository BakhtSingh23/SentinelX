/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** "1" in the static recorded-demo build that GitHub Pages serves. */
  readonly VITE_DEMO?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
