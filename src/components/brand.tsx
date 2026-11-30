import { Link } from '@tanstack/react-router'

export function Brand() {
  return (
    <Link className="brand" to="/" aria-label="SULTANIX Business overview">
      <span className="brand-mark" aria-hidden="true">
        <svg viewBox="0 0 40 40" fill="none">
          <path d="M20 3.5 24.3 15.7 36.5 20l-12.2 4.3L20 36.5l-4.3-12.2L3.5 20l12.2-4.3L20 3.5Z" fill="currentColor" />
          <path d="M20 10.2 23.1 17l6.7 3-6.7 3.1-3.1 6.7-3-6.7-6.8-3.1 6.8-3 3-6.8Z" fill="#071426" opacity=".82" />
          <circle cx="20" cy="20" r="2.1" fill="currentColor" />
          <circle cx="20" cy="3.5" r="1.15" fill="currentColor" />
          <circle cx="36.5" cy="20" r="1.15" fill="currentColor" />
          <circle cx="20" cy="36.5" r="1.15" fill="currentColor" />
          <circle cx="3.5" cy="20" r="1.15" fill="currentColor" />
        </svg>
      </span>
      <span className="brand-name-wrap">
        <span className="brand-name">SULTANIX</span>
        <span className="brand-product">BUSINESS</span>
      </span>
    </Link>
  )
}
