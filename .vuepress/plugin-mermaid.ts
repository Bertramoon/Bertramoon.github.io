import mermaid from 'mermaid'
import type { Plugin } from 'vuepress'
import { logger } from 'vuepress/utils'

export const mermaidPlugin: Plugin = {
  name: 'mermaid',
  async extendsMarkdown(md) {
    // Markdown 整页同步渲染，先在 Node 端加载图表和主题。
    const types = mermaid.getRegisteredDiagramsMetadata()
      .map(({ id }) => id)
      .filter(id => mermaid.supportsFormat(id, 'svg'))
    await mermaid.preload({ types, themes: ['auto'] })

    const renderFence = md.renderer.rules.fence!
    md.renderer.rules.fence = (tokens, index, options, env, self) => {
      const token = tokens[index]
      if (/^mermaid(?:\s|$)/i.test(token.info.trim())) {
        try {
          const { svg, width, height, diagramType } = mermaid.renderSync(token.content, {
            config: {
              theme: 'auto',
              themeVariables: { fontSize: '16px' },
              flowchart: { wrappingWidth: 360 },
            },
          })
          const src = `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}`
          return `<img class="mermaid" src="${src}" width="${width}" height="${height}" alt="Mermaid ${diagramType}">\n`
        } catch (error) {
          logger.warn(`Mermaid 渲染失败 ${env.filePathRelative}:${(token.map?.[0] ?? 0) + 1} ${error}`)
        }
      }
      return renderFence(tokens, index, options, env, self)
    }
  },
}
