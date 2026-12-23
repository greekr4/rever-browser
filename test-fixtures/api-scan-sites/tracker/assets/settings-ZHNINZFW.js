import{c as O}from"./chunk-M2E6J3FC.js";import{c as A,d as G}from"./chunk-XUZBOOYI.js";import{a as b,c as S}from"./chunk-NNM7HZO4.js";import"./chunk-CRG5QEIT.js";import{b as l,d as m,f as k,h as w,i as E,j as D,q as T}from"./chunk-S5BZNN3U.js";import{a as y,c as p,j as f,l as e,q as W,r as C,s as v}from"./chunk-G654ECO5.js";var q=l`
  query Settings {
    settings {
      notifications { assigned commented moved digest }
      members { id name color email role seenAt }
    }
  }
`,I=l`
  mutation UpdateSettings($input: SettingsInput!) {
    updateSettings(input: $input) {
      notifications { assigned commented moved digest }
    }
  }
`,M=l`
  mutation DeleteWorkspace($name: String!) {
    deleteWorkspace(name: $name) { ok }
  }
`,P=l`
  query Webhooks {
    webhooks { id url events active }
  }
`,R=[["assigned","Somebody gives me an issue"],["commented","Somebody comments on my issues"],["moved","One of my issues moves"]];function L(){let{data:s,error:n}=b(()=>m(P).then(({webhooks:o})=>o),[]);return e("section",{class:"panel",children:[e("h2",{children:"Webhooks"}),n&&e(v,{error:n}),e("table",{children:e("tbody",{children:s&&s.map(o=>e("tr",{children:[e("td",{children:o.url}),e("td",{children:o.events.join(" ")}),e("td",{children:o.active?"On":"Off"})]},o.id))})})]})}function U({name:s,onClose:n}){let[o,u]=p(""),[r,g]=p(""),c=a=>{a.preventDefault(),m(M,{name:o}).then(()=>{k.set(null),location.assign("/")},d=>g(d.message))};return e(C,{title:`Delete ${s}`,kind:"narrow",onClose:n,children:e("form",{class:"stack",onSubmit:c,children:[e("p",{children:"This removes every issue and comment for everybody. Nobody can bring them back."}),e("label",{children:["Type ",s," to go on",e("input",{value:o,autocomplete:"off",onInput:a=>u(a.target.value)})]}),r&&e("p",{class:"problem",role:"alert",children:r}),e("button",{class:"main danger",disabled:o!==s,children:"Delete this workspace"})]})})}var N=()=>e("section",{class:"panel ghost",children:[e("i",{}),e("i",{}),e("i",{})]});function H(){let s=E(),{data:n,error:o,patch:u,again:r}=b(()=>m(q).then(({settings:t})=>t),[]),[g,c]=p(!1),a=t=>T("Sign in to change your settings.",()=>m(I,{input:t})).then(i=>{i&&(u(h=>({...h,...i.updateSettings})),f("Your change is saved."))},i=>{f(i.message),r()});if(o)return e(v,{error:o,again:r});if(!n||!s)return e(N,{});let{notifications:d,members:$}=n;return e(y,{children:[e("section",{class:"panel",children:[e("h2",{children:"Mail"}),e("p",{class:"soft",children:"Send me a mail when"}),R.map(([t,i])=>e("label",{class:"toggle",children:[e("span",{children:i}),e("input",{type:"checkbox",role:"switch",checked:d[t],onChange:h=>a({[t]:h.target.checked})})]},t)),e("label",{class:"toggle",children:[e("span",{children:"Summary of my teams"}),e("select",{value:d.digest,onChange:t=>a({digest:t.target.value}),children:[e("option",{value:"off",children:"Never"}),e("option",{value:"daily",children:"Every morning"}),e("option",{value:"weekly",children:"Every Monday"})]})]})]}),e("section",{class:"panel",children:[e("h2",{children:"Members"}),e("table",{class:"members",children:[e("thead",{children:e("tr",{children:[e("th",{children:"Name"}),e("th",{children:"Email"}),e("th",{children:"Role"}),e("th",{children:"Last seen"})]})}),e("tbody",{children:$.map(t=>e("tr",{children:[e("td",{children:e("span",{class:"cell",children:[e(W,{person:t,size:22}),t.name]})}),e("td",{children:t.email}),e("td",{children:t.role}),e("td",{children:A(t.seenAt)})]},t.id))})]})]}),D("webhooks")&&e(L,{}),e("section",{class:"panel risky",children:[e("div",{children:[e("h2",{children:"Delete the workspace"}),e("p",{class:"soft",children:["Every issue and comment of ",s.name," goes away."]})]}),e("button",{type:"button",class:"plain",onClick:()=>c(!0),children:["Delete ",s.name]})]}),g&&e(U,{name:s.name,onClose:()=>c(!1)})]})}function K(){let s=w();return S("Settings"),e("main",{class:"page settings",children:[e(G,{title:"Settings"}),s===null&&e(O,{title:"Sign in to see the settings",children:"Mail and members and the workspace itself are set up here."}),s!==null&&e("div",{class:"scroll padded",children:s?e(H,{}):e(N,{})})]})}export{K as default};
