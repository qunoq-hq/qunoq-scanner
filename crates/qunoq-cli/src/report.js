(function(){var q=document.getElementById("q");if(!q)return;var rows=[].slice.call(document.querySelectorAll("#findings tbody tr"));
var sev=[].slice.call(document.querySelectorAll("input.sevf"));var src=document.getElementById("src");
function apply(){var t=q.value.toLowerCase();var on={};sev.forEach(function(c){on[c.value]=c.checked});
rows.forEach(function(r){var show=on[r.dataset.sev]!==false&&(!src.checked||r.dataset.kind==="source")&&(!t||r.textContent.toLowerCase().indexOf(t)>=0);r.style.display=show?"":"none"})}
q.addEventListener("input",apply);sev.forEach(function(c){c.addEventListener("change",apply)});src.addEventListener("change",apply)})();
