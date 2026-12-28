/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_API_URL?: string
  readonly VITE_MOSAIC_API_MODE?: 'postgresql' | 'legacy'
  readonly VITE_MOSAIC_API_URL?: string
  readonly VITE_MOSAIC_INSTALLATION_ID?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
