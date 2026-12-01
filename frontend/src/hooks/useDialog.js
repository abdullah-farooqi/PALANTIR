import { useEffect, useRef } from 'react';
import { nextFocusIndex } from '../lib/a11y';

const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),summary,[tabindex]:not([tabindex="-1"])';
// Only the newest open dialog reacts to Esc and Tab.
const stack = [];

/**
 * Keyboard behaviour every dialog and drawer needs: focus moves in, Tab stays inside,
 * Esc closes, and focus goes back to whatever opened it. Put the ref on the dialog.
 */
export function useDialog(open, onClose) {
  const ref = useRef(null);
  const close = useRef(onClose);
  close.current = onClose;

  useEffect(() => {
    const node = ref.current;
    if (!open || !node) return undefined;
    const opener = document.activeElement;
    const entry = {};
    stack.push(entry);
    const items = () => [...node.querySelectorAll(FOCUSABLE)].filter((el) => el.getClientRects().length > 0);
    if (!node.contains(document.activeElement)) {
      (node.querySelector('[data-autofocus]') || items()[0] || node).focus();
    }
    const onKey = (event) => {
      if (stack[stack.length - 1] !== entry) return;
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        close.current?.();
        return;
      }
      if (event.key !== 'Tab') return;
      const list = items();
      const next = nextFocusIndex(list.indexOf(document.activeElement), list.length, event.shiftKey);
      if (next === null) return; // the browser's own move stays inside
      event.preventDefault();
      if (list[next]) list[next].focus();
    };
    document.addEventListener('keydown', onKey, true);
    return () => {
      document.removeEventListener('keydown', onKey, true);
      stack.splice(stack.indexOf(entry), 1);
      if (opener && opener.isConnected && opener !== document.body) opener.focus();
    };
  }, [open]);

  return ref;
}
