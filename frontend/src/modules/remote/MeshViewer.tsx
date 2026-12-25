import { X } from 'lucide-react'
import { Button } from '@/components/ui/primitives'

interface MeshViewerProps {
  url: string
  hostname: string
  onClose: () => void
}

export function MeshViewer({ url, hostname, onClose }: MeshViewerProps) {
  return (
    <div className="fixed inset-0 z-50 flex flex-col bg-ink-900">
      <div className="flex items-center justify-between border-b border-ink-700 px-4 py-2">
        <div className="flex items-center gap-3">
          <span className="text-sm font-medium text-silver-100">Remote screen — {hostname}</span>
          <span className="rounded bg-green-900/50 px-2 py-0.5 text-xs text-green-400">Connected via MeshCentral</span>
        </div>
        <Button size="sm" variant="ghost" onClick={onClose}><X className="size-4" /> Disconnect</Button>
      </div>
      <iframe
        src={url}
        className="flex-1 border-0"
        allow="clipboard-read; clipboard-write; fullscreen"
        sandbox="allow-scripts allow-same-origin allow-forms allow-popups"
      />
    </div>
  )
}
