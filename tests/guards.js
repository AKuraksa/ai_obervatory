// First isolated-world script in the test copy only.
(() => {
  const calls = [];
  for (const [proto,keys] of [
    [Node.prototype,['textContent','nodeValue']],
    [Element.prototype,['innerHTML','outerHTML']],
    [HTMLElement.prototype,['innerText']],
    [HTMLInputElement.prototype,['value']],
    [HTMLTextAreaElement.prototype,['value']],
    [File.prototype,['name','webkitRelativePath','lastModified']],
    [Blob.prototype,['arrayBuffer','text','stream','slice','bytes']],
    [FileReader.prototype,['readAsArrayBuffer','readAsBinaryString','readAsDataURL','readAsText']],
    [Navigator.prototype,['clipboard','mediaDevices']],
    [Window.prototype,['localStorage','sessionStorage']]
  ]) {
    for (const key of keys) {
      const d = Object.getOwnPropertyDescriptor(proto,key);
      if (!d?.configurable) continue;
      function trap() { calls.push(key); throw Error('Forbidden read'); }
      Object.defineProperty(proto,key,d.get ? {...d,get:trap} : {...d,value:trap});
      // Exercise the guard itself before observing the fixture.
      try { Reflect.get(proto,key); if (!d.get) proto[key](); } catch {}
      if (calls.pop() !== key) throw Error('Guard failed');
    }
  }
  if (location.hostname === 'claude.ai') {
    const states = {camera:'granted',microphone:'denied',notifications:'prompt'};
    navigator.permissions.query = async ({name}) => {
      if (!(name in states)) throw Error('unsupported');
      return {state:states[name]};
    };
  }
  chrome.runtime.sendMessage({guard:'ready'});
  document.addEventListener('click',()=>setTimeout(()=>chrome.runtime.sendMessage({guard:calls.slice()}),0));
})();
