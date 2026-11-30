import { createRootRoute, HeadContent, Outlet, Scripts } from '@tanstack/react-router'
import { BusinessWorkspaceProvider } from '../business/business-workspace-context'
import type { ReactNode } from 'react'
import appCss from '../styles.css?url'
import { directionForLocale } from '../i18n/direction'

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: 'utf-8' },
      { name: 'viewport', content: 'width=device-width, initial-scale=1' },
      { name: 'theme-color', content: '#071426' },
      { name: 'description', content: 'SULTANIX Business — a considered workspace for running your business.' },
      { title: 'SULTANIX Business' },
    ],
    links: [
      { rel: 'stylesheet', href: appCss },
      { rel: 'manifest', href: '/manifest.webmanifest' },
      { rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' },
      { rel: 'preconnect', href: 'https://fonts.googleapis.com' },
      { rel: 'preconnect', href: 'https://fonts.gstatic.com', crossOrigin: 'anonymous' },
      { rel: 'stylesheet', href: 'https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Sora:wght@400;500;600;700;800&display=swap' },
    ],
  }),
  component: RootComponent,
  notFoundComponent: NotFoundPage,
})

function RootComponent() {
  return (
    <BusinessWorkspaceProvider>
      <RootDocument>
        <Outlet />
      </RootDocument>
    </BusinessWorkspaceProvider>
  )
}

function RootDocument({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en" dir={directionForLocale('en')} data-theme="light">
      <head><HeadContent /></head>
      <body>
        {children}
        <Scripts />
      </body>
    </html>
  )
}

function NotFoundPage() {
  return (
    <main className="not-found"><span className="not-found-code">404</span><h1>This page isn’t here.</h1><p>That address doesn’t match a SULTANIX Business workspace page.</p><a className="button-primary" href="/">Return to overview</a></main>
  )
}
