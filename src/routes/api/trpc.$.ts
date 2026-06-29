import { createFileRoute } from '@tanstack/react-router'
import { fetchRequestHandler } from '@trpc/server/adapters/fetch'
import { appRouter } from '~/integrations/trpc/router'

const API_TOKEN = process.env.CLAWDBOT_API_TOKEN

function isAuthenticated(request: Request): boolean {
  if (!API_TOKEN) return true

  const authHeader = request.headers.get('authorization')
  if (authHeader) {
    const match = authHeader.match(/^Bearer\s+(.+)$/i)
    if (match && match[1] === API_TOKEN) return true
  }

  const url = new URL(request.url)
  const queryToken = url.searchParams.get('token')
  if (queryToken === API_TOKEN) return true

  return false
}

async function handler({ request }: { request: Request }) {
  if (!isAuthenticated(request)) {
    return new Response(JSON.stringify({ error: 'Unauthorized' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    })
  }

  return fetchRequestHandler({
    endpoint: '/api/trpc',
    req: request,
    router: appRouter,
    createContext: () => ({}),
  })
}

export const Route = createFileRoute('/api/trpc/$')({
  server: {
    handlers: {
      GET: handler,
      POST: handler,
    },
  },
})
