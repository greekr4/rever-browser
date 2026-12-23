import{g as a,h as d}from"./chunk-G654ECO5.js";var I=JSON.parse(document.getElementById("boot").textContent),s=(e,...t)=>e.reduce((n,l,i)=>n+t[i-1]+l).trim(),O=e=>e.match(/(?:query|mutation|subscription) (\w+)/)[1],S={NETWORK:"The server does not answer. Check your connection.",UNAUTHENTICATED:"Sign in first.",BAD_CREDENTIALS:"Email or password is wrong.",NOT_FOUND:"This does not exist or was removed.",WORKSPACE_DELETED:"This workspace was deleted.",WRONG_NAME:"This is not the name of the workspace.",EMPTY_TITLE:"Give the issue a title.",EMPTY_COMMENT:"Write something first."},c=class extends Error{constructor(t){super(S[t]||"Something went wrong. Try again."),this.code=t}},p=[],T=()=>{},E=e=>{T=e};function h(e){return new Promise((t,n)=>{p.length||setTimeout(A,0),p.push({body:e,resolve:t,reject:n})})}async function A(){let e=p;p=[];let t=e.map(n=>n.body);try{let n=await fetch(I.endpoint,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(t.length>1?t:t[0])}),l=[].concat(await n.json());e.forEach((i,N)=>{let{data:y,errors:w}=l[N];if(!w){i.resolve(y);return}let{code:m}=w[0].extensions;m==="UNAUTHENTICATED"&&T(),i.reject(new c(m))})}catch{e.forEach(n=>n.reject(new c("NETWORK")))}}var r=(e,t={})=>h({operationName:O(e),query:e,variables:t}),W=(e,t,n)=>h({operationName:e,variables:n,extensions:{persistedQuery:{version:1,sha256Hash:t}}});var x=s`
  fragment Me on Viewer {
    id
    name
    color
    email
    role
    unread
  }
`,k=s`
  query Viewer {
    viewer { ...Me }
  }
  ${x}
`,C=s`
  query Workspace {
    workspace {
      id
      name
      now
      cycle
      features
      teams { id name }
      states { id name }
      labels { id name color }
      members { id name color }
    }
  }
`,U=s`
  mutation SignIn($email: String!, $password: String!) {
    signIn(email: $email, password: $password) {
      viewer { ...Me }
    }
  }
  ${x}
`,v=s`
  mutation SignOut {
    signOut { ok }
  }
`,o=a(void 0),u=a(null);E(()=>o.set(null));var _=()=>d(o),P=()=>d(u),q=e=>!!(u.get()&&u.get().features.includes(e)),R=()=>r(k).then(e=>o.set(e.viewer),()=>o.set(null)),$=()=>r(C).then(e=>u.set(e.workspace));async function V(e,t){let n=await r(U,{email:e,password:t});o.set(n.signIn.viewer)}async function j(){await r(v).catch(e=>{if(e.code!=="UNAUTHENTICATED")throw e}),o.set(null)}var f=a(null);function g(e){return new Promise(t=>{f.set({reason:e,done(n){f.set(null),t(n)}})})}async function G(e,t){if(!o.get()&&!await g(e))return null;try{return await t()}catch(n){if(n.code!=="UNAUTHENTICATED")throw n;return await g(e)?t():null}}export{I as a,s as b,O as c,r as d,W as e,o as f,u as g,_ as h,P as i,q as j,R as k,$ as l,V as m,j as n,f as o,g as p,G as q};
