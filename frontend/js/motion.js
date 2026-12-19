
(() => {
  "use strict";

  const initMotion = () => {
    const reduceMotion = window.matchMedia(
      "(prefers-reduced-motion: reduce)"
    ).matches;

    // Scroll reveal: presentation only.
    const targets = document.querySelectorAll(
      "main section, .stat-card, .stats article, .quick-card, .quick-links a, .cards article, .steps article"
    );

    if (!reduceMotion && "IntersectionObserver" in window) {
      targets.forEach((element, index) => {
        element.classList.add("reveal");

        if (index % 4) {
          element.classList.add(`reveal-delay-${index % 4}`);
        }
      });

      const observer = new IntersectionObserver(entries => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      }, { threshold: 0.08 });

      targets.forEach(element => observer.observe(element));
    } else {
      targets.forEach(element => {
        element.classList.add("is-visible");
      });
    }

    // Subtle card tilt on desktop.
    if (
      !reduceMotion &&
      window.matchMedia("(pointer: fine)").matches
    ) {
      document.querySelectorAll(
        ".stat-card, .stats article, .cards article, .quick-card, .quick-links a"
      ).forEach(card => {

        card.addEventListener("pointermove", event => {
          const rect = card.getBoundingClientRect();

          const x = (event.clientX - rect.left) / rect.width - 0.5;
          const y = (event.clientY - rect.top) / rect.height - 0.5;

          card.style.transform =
            `perspective(850px) rotateX(${-y * 3}deg) rotateY(${x * 4}deg)`;
        });

        card.addEventListener("pointerleave", () => {
          card.style.transform = "";
        });
      });
    }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initMotion);
  } else {
    initMotion();
  }
})();
