<template>
  <GenericContainer class="timeline-wrapper">
    <ul class="timeline-content">
      <li v-for="year in years" :key="year">
        <h2 class="year">{{ year }}</h2>
        <ul class="year-wrapper">
          <li v-for="post in byYear[year]" :key="post.path" class="item">
            <span class="date">{{ post.date }}</span>
            <RouterLink class="title" :to="post.path">{{ post.title }}</RouterLink>
          </li>
        </ul>
      </li>
    </ul>
  </GenericContainer>
</template>

<script setup lang="ts">
import GenericContainer from '@components/GenericContainer/index.vue'
import { useExtendPageData } from '@vuepress-reco/vuepress-plugin-page/composables'

type TimelineEntry = { date: string; path: string; title: string }

const { posts } = useExtendPageData()
const byYear: Record<string, TimelineEntry[]> = {}

for (const { frontmatter, path, title } of Object.values(posts)) {
  // 直接取原始年月日，避免时区转换改变发布日期。
  const match = /^(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?=$|T|\s)/.exec(frontmatter.date)
  if (!match) continue

  const [, year, month, day] = match
  const date = `${month.padStart(2, '0')}-${day.padStart(2, '0')}`
  byYear[year] ??= []
  byYear[year].push({ date, path, title })
}

const years = Object.keys(byYear).sort((a, b) => Number(b) - Number(a))
</script>
