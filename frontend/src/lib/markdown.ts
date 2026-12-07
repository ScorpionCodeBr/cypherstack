/**
 * A tiny Markdown renderer (headings, bold, italic, code, links,
 * blockquotes, paragraphs). Deliberately dependency-free and safe:
 * all HTML is escaped before formatting is applied.
 */

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function inline(text: string): string {
  let out = escapeHtml(text)
  out = out.replace(/`([^`]+)`/g, '<code>$1</code>')
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
  out = out.replace(/\*([^*]+)\*/g, '<em>$1</em>')
  out = out.replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
  return out
}

export function renderMarkdown(md: string): string {
  const lines = md.replace(/\r\n/g, '\n').split('\n')
  const blocks: string[] = []
  let paragraph: string[] = []

  const flush = () => {
    if (paragraph.length > 0) {
      blocks.push(`<p>${paragraph.map(inline).join('<br/>')}</p>`)
      paragraph = []
    }
  }

  for (const line of lines) {
    if (line.startsWith('### ')) {
      flush()
      blocks.push(`<h3>${inline(line.slice(4))}</h3>`)
    } else if (line.startsWith('## ')) {
      flush()
      blocks.push(`<h2>${inline(line.slice(3))}</h2>`)
    } else if (line.startsWith('# ')) {
      flush()
      blocks.push(`<h2>${inline(line.slice(2))}</h2>`)
    } else if (line.startsWith('&gt; ') || line.startsWith('> ')) {
      flush()
      blocks.push(`<blockquote>${inline(line.slice(2))}</blockquote>`)
    } else if (line.trim() === '') {
      flush()
    } else {
      paragraph.push(line)
    }
  }
  flush()
  return blocks.join('\n')
}
