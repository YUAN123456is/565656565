(function () {
  function toast(text, isError) {
    var old = document.getElementById('admin-ui-toast');
    if (old) old.remove();
    var box = document.createElement('div');
    box.id = 'admin-ui-toast';
    box.textContent = text;
    box.style.cssText = [
      'position:fixed',
      'right:18px',
      'top:18px',
      'z-index:100000',
      'max-width:520px',
      'padding:12px 16px',
      'border-radius:14px',
      'box-shadow:0 18px 50px rgba(15,23,42,.18)',
      'font-size:13px',
      'line-height:1.5',
      'background:' + (isError ? '#fee2e2' : '#dcfce7'),
      'color:' + (isError ? '#991b1b' : '#166534'),
      'border:1px solid ' + (isError ? '#fecaca' : '#bbf7d0')
    ].join(';');
    document.body.appendChild(box);
    setTimeout(function () { box.remove(); }, 2600);
  }

  function copyText(text) {
    if (!text) return Promise.resolve(false);
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; });
    }
    return new Promise(function (resolve, reject) {
      try {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        var ok = document.execCommand('copy');
        ta.remove();
        ok ? resolve(true) : reject(new Error('copy rejected'));
      } catch (err) {
        reject(err);
      }
    });
  }

  document.addEventListener('dblclick', function (event) {
    var field = event.target.closest('.copy-field.has-value, .admin-copy-block[data-copy-text]');
    if (!field) return;
    var text = field.dataset.full || field.dataset.copyText || field.textContent || '';
    text = text.trim();
    if (!text || text === '-') return;
    copyText(text).then(function () {
      field.classList.add('copied');
      toast('已复制', false);
      setTimeout(function () { field.classList.remove('copied'); }, 900);
    }).catch(function () {
      toast('复制失败，请手动复制', true);
    });
  });

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('.table-container table').forEach(function (table) {
      if (table.parentElement && table.parentElement.classList.contains('admin-table-scroll')) return;
      var wrap = document.createElement('div');
      wrap.className = 'admin-table-scroll';
      table.parentNode.insertBefore(wrap, table);
      wrap.appendChild(table);
    });
  });
})();
