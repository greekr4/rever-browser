import{c as G}from"./chunk-M2E6J3FC.js";import{a as S}from"./chunk-XSE2IHHI.js";import{a as E}from"./chunk-LCAN2TUP.js";import"./chunk-MS2TRZV2.js";import{c as P,d as g}from"./chunk-XUZBOOYI.js";import{a as k,c as x}from"./chunk-NNM7HZO4.js";import{a as I,j as A}from"./chunk-CRG5QEIT.js";import{b as u,d as p,f as c,h as $}from"./chunk-S5BZNN3U.js";import{a as y,c as m,j as C,l as e,n as M,q as R,s as q,t as f}from"./chunk-G654ECO5.js";var Y=u`
  query Inbox {
    inbox {
      id
      kind
      text
      at
      read
      actor { ...Person }
      issue { ...IssueCard }
    }
  }
  ${I}
`,z=u`
  mutation MarkRead($ids: [ID!]!) {
    markRead(ids: $ids) { unread }
  }
`,B=s=>({assigned:"gave this to you",mentioned:s.text,commented:s.text,moved:`moved it to ${s.text}`})[s.kind],D=()=>e("ul",{children:[0,1,2,3,4,5].map(s=>e("li",{class:"ghost",children:[e("i",{}),e("i",{})]},s))});function F(){let{data:s,error:d,patch:h,again:H}=k(()=>p(Y).then(({inbox:t})=>t),[]),[i,N]=m(null),[r,O]=m(!0);A(({issue:t})=>t&&h(n=>n.map(a=>a.issue.id===t.id?{...a,issue:t}:a)));let b=t=>p(z,{ids:t}).then(({markRead:n})=>{h(a=>a.map(l=>t.includes(l.id)?{...l,read:!0}:l)),c.set({...c.get(),unread:n.unread})},n=>C(n.message)),V=t=>{t.read||b([t.id]),innerWidth<900?E(`/issue/${t.issue.id}`):N(t)},o=s?s.filter(t=>!t.read):[],v=s?s.filter(t=>r||!t.read||i&&i.id===t.id):[];return e(y,{children:[e(g,{title:"Inbox",note:s&&o.length>0&&`${o.length} new`,children:[e("button",{type:"button",class:"plain","aria-pressed":!r,onClick:()=>O(!r),children:"Only new"}),e("button",{type:"button",class:"plain",disabled:!o.length,onClick:()=>b(o.map(t=>t.id)),children:"Mark all as read"})]}),e("div",{class:"split",children:[e("div",{class:"messages",children:[d&&e(q,{error:d,again:H}),!s&&!d&&e(D,{}),s&&!v.length&&e(f,{title:"You read everything",children:e("p",{children:"New messages show up here."})}),e("ul",{children:v.map(t=>e("li",{children:e("button",{type:"button",class:t.read?"":"new","aria-current":i&&i.id===t.id?"true":void 0,onClick:()=>V(t),children:[e(R,{person:t.actor,size:28}),e("span",{class:"what",children:[e("span",{children:[e("small",{children:t.issue.id})," ",e("b",{children:t.issue.title})]}),e("span",{children:[t.actor.name.split(" ")[0],t.kind==="commented"||t.kind==="mentioned"?": ":" ",B(t)]})]}),e("span",{class:"when",children:[e(M,{state:t.issue.state}),e("time",{children:P(t.at)})]})]})},t.id))})]}),e("div",{class:"preview",children:i?e(S,{id:i.issue.id},i.issue.id):e(f,{title:"Pick a message",children:e("p",{children:"Its issue opens here."})})})]})]})}function K(){let s=$();return x("Inbox"),e("main",{class:"page inbox",children:[s?e(F,{}):e(g,{title:"Inbox"}),s===void 0&&e("div",{class:"split","aria-busy":"true",children:e("div",{class:"messages",children:e(D,{})})}),s===null&&e(G,{title:"Sign in to see your inbox",children:"You find everything here that people send your way."})]})}export{K as default};
