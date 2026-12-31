// hvault.top — Minimal client-side interactions (no backend required)

(function () {
  // Mobile navigation toggle
  const menuBtn = document.getElementById('mobile-menu-btn');
  const mobileMenu = document.getElementById('mobile-menu');
  const iconOpen = document.getElementById('menu-icon-open');
  const iconClose = document.getElementById('menu-icon-close');

  if (menuBtn && mobileMenu) {
    const closeMenu = () => {
      mobileMenu.classList.add('hidden');
      menuBtn.setAttribute('aria-expanded', 'false');
      if (iconOpen && iconClose) {
        iconOpen.classList.remove('hidden');
        iconClose.classList.add('hidden');
      }
    };

    menuBtn.addEventListener('click', () => {
      const isHidden = mobileMenu.classList.contains('hidden');
      if (isHidden) {
        mobileMenu.classList.remove('hidden');
        menuBtn.setAttribute('aria-expanded', 'true');
        if (iconOpen && iconClose) {
          iconOpen.classList.add('hidden');
          iconClose.classList.remove('hidden');
        }
      } else {
        closeMenu();
      }
    });

    mobileMenu.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', closeMenu);
    });
  }

  // One-click Copy Email buttons
  document.querySelectorAll('[data-copy-email]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const email = btn.getAttribute('data-copy-email') || 'bussiness@hvault.top';
      const label = btn.querySelector('[data-copy-label]');
      const iconCopy = btn.querySelector('[data-icon-copy]');
      const iconCheck = btn.querySelector('[data-icon-check]');

      let copied = false;
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(email);
          copied = true;
        }
      } catch (_) {
        copied = false;
      }

      if (!copied) {
        const temp = document.createElement('textarea');
        temp.value = email;
        temp.setAttribute('readonly', '');
        temp.style.position = 'fixed';
        temp.style.opacity = '0';
        document.body.appendChild(temp);
        temp.select();
        try {
          copied = document.execCommand('copy');
        } catch (_) {
          copied = false;
        }
        document.body.removeChild(temp);
      }

      if (label && copied) {
        const originalText = label.textContent;
        label.textContent = 'Copied';
        btn.classList.add('border-cyan-400/60', 'text-cyan-300');
        if (iconCopy && iconCheck) {
          iconCopy.classList.add('hidden');
          iconCheck.classList.remove('hidden');
        }

        window.setTimeout(() => {
          label.textContent = originalText;
          btn.classList.remove('border-cyan-400/60', 'text-cyan-300');
          if (iconCopy && iconCheck) {
            iconCopy.classList.remove('hidden');
            iconCheck.classList.add('hidden');
          }
        }, 2000);
      }
    });
  });

  // Subtle fade-in on scroll
  const revealItems = document.querySelectorAll('.reveal');
  if (revealItems.length > 0) {
    if ('IntersectionObserver' in window) {
      const observer = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              entry.target.classList.add('is-visible');
              observer.unobserve(entry.target);
            }
          });
        },
        { threshold: 0.12, rootMargin: '0px 0px -24px 0px' }
      );
      revealItems.forEach((el) => observer.observe(el));
    } else {
      revealItems.forEach((el) => el.classList.add('is-visible'));
    }
  }
})();
