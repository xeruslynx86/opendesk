import type { OpenDeskPreloadApi } from '../main/preload';

declare global {
  interface Window {
    opendesk: OpenDeskPreloadApi;
  }
}

export {};
