let clicks = 0;
document.querySelector('form').addEventListener('submit',e=>e.preventDefault());
document.querySelector('button').onclick=()=>document.querySelector('output').value=String(++clicks);
document.ondragover=document.ondrop=e=>e.preventDefault();
