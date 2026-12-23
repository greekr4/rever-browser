import { router } from './router.js';

/** A link inside the site. With `prefetch` the page loads while the pointer rests on it. */
export function Link({ href, prefetch, onClick, children, ...rest }) {
  const warm = prefetch ? () => router.prefetch(href) : undefined;
  const follow = (event) => {
    if (onClick) onClick(event);
    if (event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    router.push(href);
  };
  return <a {...rest} href={href} onMouseEnter={warm} onFocus={warm} onTouchStart={warm} onClick={follow}>{children}</a>;
}
