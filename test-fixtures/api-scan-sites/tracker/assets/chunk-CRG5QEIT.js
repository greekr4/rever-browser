import{b as t,d as i,q as n}from"./chunk-S5BZNN3U.js";import{d as a,f as d,j as c,k as I}from"./chunk-G654ECO5.js";var f=t`
  fragment Person on Member {
    id
    name
    color
  }
`,o=t`
  fragment IssueCard on Issue {
    id
    title
    team
    state
    priority
    estimate
    cycle
    updatedAt
    commentCount
    labels
    assignee { ...Person }
  }
  ${f}
`,g=t`
  query Board($team: ID!, $filter: IssueFilter) {
    board(team: $team, filter: $filter) {
      team
      columns {
        state
        issues { ...IssueCard }
      }
    }
  }
  ${o}
`,x=t`
  query IssueList($team: ID, $filter: IssueFilter, $first: Int!, $after: String) {
    issues(team: $team, filter: $filter, first: $first, after: $after) {
      totalCount
      groups { state count }
      nodes { ...IssueCard }
      pageInfo { hasNextPage endCursor }
    }
  }
  ${o}
`,y=t`
  query Issue($id: ID!) {
    issue(id: $id) {
      ...IssueCard
      description
      createdAt
      creator { ...Person }
      comments { id body createdAt author { ...Person } }
      activity { id kind to at actor { ...Person } }
    }
  }
  ${o}
`,C=t`
  mutation AddComment($issue: ID!, $body: String!) {
    addComment(issue: $issue, body: $body) {
      comment { id body createdAt author { ...Person } }
    }
  }
  ${f}
`,E=t`
  mutation MergeIssues($into: ID!, $ids: [ID!]!) {
    mergeIssues(into: $into, ids: $ids) {
      issue { ...IssueCard }
    }
  }
  ${o}
`,b=t`
  query SearchIssues($text: String!, $first: Int!) {
    searchIssues(text: $text, first: $first) { ...IssueCard }
  }
  ${o}
`,h=t`
  query ExportIssues($team: ID, $filter: IssueFilter) {
    exportIssues(team: $team, filter: $filter) {
      filename
      rows
      content
    }
  }
`;var p=t`
  mutation UpdateIssue($id: ID!, $input: IssueInput!) {
    updateIssue(id: $id, input: $input) {
      issue { ...IssueCard }
    }
  }
  ${o}
`,l=t`
  mutation CreateIssue($input: IssueInput!) {
    createIssue(input: $input) {
      issue { ...IssueCard }
    }
  }
  ${o}
`,u=new Set,m=e=>u.forEach(s=>s(e));function w(e){let s=d(e);s.current=e,a(()=>{let r=$=>s.current($);return u.add(r),()=>u.delete(r)},[])}async function R(e,s){try{let r=await n("Sign in to change issues.",()=>i(p,{id:e.id,input:s}));return r?(m({issue:r.updateIssue.issue}),!0):!1}catch(r){return c(r.message),!1}}var M=(e="todo")=>n("Sign in to write an issue.",()=>I.set({name:"compose",state:e}));async function T(e){let s=await i(l,{input:e});return m({created:s.createIssue.issue}),s.createIssue.issue}function O(e){let s=r=>e.has(r)?Number(e.get(r)):void 0;return{text:e.get("q")||void 0,assignee:e.get("assignee")||void 0,label:e.get("label")||void 0,priority:s("priority"),cycle:s("cycle")}}export{o as a,g as b,x as c,y as d,C as e,E as f,b as g,h,m as i,w as j,R as k,M as l,T as m,O as n};
