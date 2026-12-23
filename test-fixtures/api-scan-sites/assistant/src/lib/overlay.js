import { store } from './store.js';

/** The window that a part of the page opens above everything else. */
export const overlay = store(null);
export const closeOverlay = () => overlay.set(null);

/** Something in front of the page that takes Escape for itself. */
export const inFront = () => document.querySelector('[role=dialog], [role=menu], [role=listbox], .rename, .help iframe:not([hidden])');
