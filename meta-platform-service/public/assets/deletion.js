(function () {
  'use strict';

  var authSelect = document.getElementById('auth_type');
  if (!authSelect) {
    return;
  }

  function syncVisibleFields() {
    var selected = authSelect.value;
    var groups = document.querySelectorAll('.token-group');
    for (var i = 0; i < groups.length; i++) {
      var el = groups[i];
      if (el.getAttribute('data-for') === selected) {
        el.classList.remove('is-hidden');
      } else {
        el.classList.add('is-hidden');
      }
    }
  }

  authSelect.addEventListener('change', syncVisibleFields);
  syncVisibleFields();
})();
