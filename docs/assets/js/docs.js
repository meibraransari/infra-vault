(function () {
  var toggle = document.getElementById('menu-toggle');
  var sidebar = document.getElementById('sidebar');
  var backdrop = document.getElementById('sidebar-backdrop');
  var search = document.getElementById('nav-search');

  function setMenu(open) {
    if (!sidebar || !backdrop || !toggle) return;
    sidebar.classList.toggle('open', open);
    backdrop.classList.toggle('open', open);
    toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  if (toggle) {
    toggle.addEventListener('click', function () {
      setMenu(!sidebar.classList.contains('open'));
    });
  }
  if (backdrop) {
    backdrop.addEventListener('click', function () {
      setMenu(false);
    });
  }

  if (search) {
    search.addEventListener('input', function () {
      var q = search.value.trim().toLowerCase();
      var groups = document.querySelectorAll('#sidebar-nav .nav-group');
      groups.forEach(function (group) {
        var visibleCount = 0;
        var items = group.querySelectorAll('li');
        items.forEach(function (li) {
          var link = li.querySelector('a');
          var title = link ? (link.getAttribute('data-title') || link.textContent.toLowerCase()) : '';
          var match = !q || title.indexOf(q) !== -1;
          li.classList.toggle('hidden', !match);
          if (match) visibleCount += 1;
        });
        group.classList.toggle('hidden', visibleCount === 0);
      });
    });

    document.addEventListener('keydown', function (e) {
      if (e.key === '/' && document.activeElement && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) {
        e.preventDefault();
        search.focus();
      }
    });
  }

  document.querySelectorAll('.doc-article pre').forEach(function (pre) {
    var wrap = document.createElement('div');
    wrap.className = 'pre-wrap';
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy-btn';
    btn.textContent = 'Copy';
    btn.addEventListener('click', function () {
      var code = pre.querySelector('code');
      var text = (code ? code.innerText : pre.innerText) || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          btn.textContent = 'Copied';
          setTimeout(function () { btn.textContent = 'Copy'; }, 1500);
        });
      }
    });
    wrap.appendChild(btn);
  });
})();
