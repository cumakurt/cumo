// SPDX-License-Identifier: AGPL-3.0-only
// Evaluated only in a throwaway page. Returned values remain untrusted metadata.
(function (fullSite) {
  const roots=[{node:document,frame:false,shadow:false}],nodes=[];let rootsOmitted=false;
  for(let index=0;index<roots.length&&(fullSite||index<16);index++){
    const {node:root,frame,shadow:rootShadow}=roots[index];
    for(const element of root.querySelectorAll('*')){
      if(!fullSite&&nodes.length>=2048){rootsOmitted=true;break;}
      nodes.push({element,shadow:rootShadow,frame});
      if(element.shadowRoot){if(fullSite||roots.length<16)roots.push({node:element.shadowRoot,shadow:true,frame});else rootsOmitted=true;}
      if(element.tagName==='IFRAME'){try{if(element.contentDocument){if(fullSite||roots.length<16)roots.push({node:element.contentDocument,shadow:false,frame:true});else rootsOmitted=true;}}catch(_){rootsOmitted=true;}}
    }
  }
  const links=[],forms=[],actions=[];let index=0;
  for(const {element,shadow,frame} of nodes){
    if(element.tagName==='A'&&element.hasAttribute('href')&&(fullSite||links.length<64))links.push({url:element.href,shadow,frame});
    if(element.tagName==='FORM'&&(fullSite||forms.length<16)){
      const inputs=Array.from(element.elements).slice(0,fullSite?undefined:64).filter(field=>field.name).map(field=>({name:String(field.name).slice(0,80),kind:String(field.type||field.tagName).slice(0,32)}));
      forms.push({action:element.action,method:String(element.method||'GET').toUpperCase(),inputs,shadow,frame});
    }
    if((element.tagName==='A'&&element.hasAttribute('href'))||(element.tagName==='BUTTON'&&!element.form)||(element.getAttribute('role')==='link'&&!element.form)){
      const ordinal=index++,rect=element.getBoundingClientRect();
      if((fullSite||actions.length<32)&&!element.disabled&&rect.width>0&&rect.height>0&&getComputedStyle(element).visibility!=='hidden'){
        const descriptor={tag:element.tagName,href:element.tagName==='A'?element.href:'',label:String(element.textContent||'').trim().slice(0,80)};
        actions.push({index:ordinal,...descriptor,signature:JSON.stringify(descriptor)});
      }
    }
  }
  const html=roots.map(({node})=>node.documentElement?node.documentElement.outerHTML:(node.innerHTML||'')).join('\n');
  return {html:html.slice(0,fullSite?1048576:65536),complete:html.length<=(fullSite?1048576:65536)&&!rootsOmitted,links,forms,actions};
})(false)
