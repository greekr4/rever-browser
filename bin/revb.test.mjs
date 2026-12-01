import { describe, expect, it } from 'vitest'

import { SocketClient, extractMarkdown, fetchRest, flagsToArgs, format, parsePage, parseTruncated, toValue, userDataDir } from './revb.mjs'

describe('extractMarkdown', () => {
  it('마커 뒤의 마크다운만 잘라 돌려준다', () => {
    const snap = 'url: http://x\ntitle: t\n\n- button "A" [ref=r1]\n\n--- page markdown ---\n# 제목\n\n본문'
    expect(extractMarkdown(snap)).toBe('# 제목\n\n본문')
  })

  it('마커가 없으면 null을 돌려준다', () => {
    expect(extractMarkdown('- button "A" [ref=r1]')).toBeNull()
  })
})

describe('toValue', () => {
  it('JSON 텍스트는 객체로 바꾼다', () => {
    expect(toValue('[{"a":1}]')).toEqual([{ a: 1 }])
    expect(toValue('  {"x":true}\n')).toEqual({ x: true })
  })

  it('JSON이 아닌 텍스트는 문자열 그대로 둔다', () => {
    expect(toValue('- button "OK" [ref=r1]')).toBe('- button "OK" [ref=r1]')
    expect(toValue('{ not json')).toBe('{ not json')
  })
})

describe('절단 페이징', () => {
  const footer = (shown, total, id) =>
    `\n\n[truncated: showing ${shown} of ${total} chars. Call tool_result_more with resultId="${id}", offset=${shown} for the rest.]`

  it('절단 푸터를 떼어 resultId와 offset을 읽는다', () => {
    expect(parseTruncated('abc' + footer(3, 10, 'res_4'))).toEqual({ head: 'abc', total: 10, resultId: 'res_4', offset: 3 })
    expect(parseTruncated('no footer here')).toBeNull()
  })

  it('tool_result_more 페이지 푸터를 해석한다', () => {
    expect(parsePage('def\n\n[more: call tool_result_more resultId="res_4", offset=6 (4 chars left)]')).toEqual({ slice: 'def', nextOffset: 6 })
    expect(parsePage('ghij\n\n[end of result: 10 chars total]')).toEqual({ slice: 'ghij', nextOffset: null })
  })

  it('푸터 없이 전체 텍스트를 이어 받는다', async () => {
    const full = '{"items":[1,2,3,4,5,6,7,8,9]}'
    const more = async (id, offset) => {
      expect(id).toBe('res_1')
      const end = Math.min(offset + 8, full.length)
      return end < full.length
        ? `${full.slice(offset, end)}\n\n[more: call tool_result_more resultId="res_1", offset=${end} (${full.length - end} chars left)]`
        : `${full.slice(offset)}\n\n[end of result: ${full.length} chars total]`
    }
    const out = await fetchRest(full.slice(0, 5) + footer(5, full.length, 'res_1'), more)
    expect(out).toBe(full)
    expect(toValue(out)).toEqual({ items: [1, 2, 3, 4, 5, 6, 7, 8, 9] })
  })

  it('페이지 상한에 닿으면 남은 위치를 담은 푸터를 남긴다', async () => {
    const more = async (_id, offset) =>
      `x\n\n[more: call tool_result_more resultId="res_9", offset=${offset + 1} (99 chars left)]`
    const out = await fetchRest('a' + footer(1, 100, 'res_9'), more, 2)
    expect(out).toMatch(/^axx\n\n\[truncated: revb stopped after 2 pages at 3 of 100 chars/)
  })

  it('절단되지 않은 결과는 그대로 돌려준다', async () => {
    expect(await fetchRest('short', async () => '')).toBe('short')
  })
})

describe('SocketClient.call', () => {
  const footer = (shown, total, id) =>
    `\n\n[truncated: showing ${shown} of ${total} chars. Call tool_result_more with resultId="${id}", offset=${shown} for the rest.]`
  // The server answers a call with `{ ok, result }`; the text is inside `result`.
  const reply = (text) => ({ ok: true, result: { content: [{ type: 'text', text }] } })

  const clientAnswering = (answer) => {
    const client = Object.create(SocketClient.prototype)
    client.request = answer
    return client
  }

  it('reads_the_rest_of_a_long_result_from_the_reply_result', async () => {
    const full = '{"items":[1,2,3,4,5]}'
    const asked = []
    const client = clientAnswering(async (tool, args) => {
      asked.push(tool)
      if (tool === 'get_request') return reply(full.slice(0, 5) + footer(5, full.length, 'res_1'))
      expect(args).toEqual({ resultId: 'res_1', offset: 5, limit: 60_000 })
      return reply(full.slice(5) + '\n\n[end of result: 20 chars total]')
    })
    expect(await client.call('get_request', {})).toEqual({ items: [1, 2, 3, 4, 5] })
    expect(asked).toEqual(['get_request', 'tool_result_more'])
  })

  it('raises_the_servers_reason_when_the_next_page_is_refused', async () => {
    const client = clientAnswering(async (tool) =>
      tool === 'tool_result_more'
        ? { ok: false, error: 'unknown or expired resultId: res_1' }
        : reply('abc' + footer(3, 10, 'res_1'))
    )
    await expect(client.call('get_request', {})).rejects.toThrow('unknown or expired resultId: res_1')
  })
})

describe('flagsToArgs', () => {
  const schema = {
    type: 'object',
    properties: {
      url: { type: 'string' },
      full: { type: 'boolean' },
      tab: { type: 'integer' },
      ratio: { type: 'number' },
      hosts: { type: 'array', items: { type: 'string' } },
      filter: { type: 'object' },
    },
    required: ['url'],
  }

  it('스키마의 타입대로 값을 바꾼다', () => {
    const args = flagsToArgs(schema, ['--url', 'http://x', '--tab=2', '--ratio', '0.5'])
    expect(args).toEqual({ url: 'http://x', tab: 2, ratio: 0.5 })
  })

  it('불린 플래그는 단독이면 true이고 =false로 끈다', () => {
    expect(flagsToArgs(schema, ['--full'])).toEqual({ full: true })
    expect(flagsToArgs(schema, ['--full=false'])).toEqual({ full: false })
  })

  it('배열 플래그는 반복하거나 JSON 하나로 넘긴다', () => {
    expect(flagsToArgs(schema, ['--hosts', 'a.test', '--hosts', 'b.test'])).toEqual({ hosts: ['a.test', 'b.test'] })
    expect(flagsToArgs(schema, ['--hosts', '["a.test","b.test"]'])).toEqual({ hosts: ['a.test', 'b.test'] })
  })

  it('{ 나 [ 로 시작하는 값은 JSON이다', () => {
    expect(flagsToArgs(schema, ['--filter', '{"a":1}'])).toEqual({ filter: { a: 1 } })
  })

  it('스키마에 없는 인자는 거절하고 가능한 인자를 알려준다', () => {
    expect(() => flagsToArgs(schema, ['--nope', '1'])).toThrow(/--nope.*--url/)
    expect(() => flagsToArgs(schema, ['--full', 'yes'])).toThrow(/yes/)
  })

  it('타입이 맞지 않는 값은 거절한다', () => {
    expect(() => flagsToArgs(schema, ['--tab', '1.5'])).toThrow(/--tab/)
    expect(() => flagsToArgs(schema, ['--full=maybe'])).toThrow(/--full/)
    expect(() => flagsToArgs(schema, ['--url'])).toThrow(/--url needs a value/)
    expect(() => flagsToArgs(schema, ['--filter', '{oops'])).toThrow(/--filter/)
  })
})

describe('format', () => {
  it('문자열은 그대로 찍고 줄을 끝낸다', () => {
    expect(format('- button "OK" [ref=r1]')).toBe('- button "OK" [ref=r1]\n')
  })

  it('그 외에는 들여쓴 JSON이다', () => {
    expect(format([{ a: 1 }])).toBe('[\n  {\n    "a": 1\n  }\n]\n')
    expect(format(3)).toBe('3\n')
  })
})

describe('userDataDir', () => {
  it('REVER_USER_DATA_DIR가 있으면 그것을 쓴다', () => {
    expect(userDataDir({ REVER_USER_DATA_DIR: '/tmp/e2e' }, 'darwin', '/h')).toBe('/tmp/e2e')
  })

  it('OS별 appData 아래 rever-browser를 가리킨다', () => {
    expect(userDataDir({}, 'darwin', '/h')).toBe('/h/Library/Application Support/rever-browser')
    expect(userDataDir({ APPDATA: 'C:\\AD' }, 'win32', '/h')).toMatch(/C:\\AD.rever-browser$/)
    expect(userDataDir({}, 'linux', '/h')).toBe('/h/.config/rever-browser')
  })
})
