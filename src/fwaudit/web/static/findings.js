// Traitement des constats : saisie non enregistrée, échec d'une requête, liste calée sur le constat.
"use strict";
(() => {
  const byId = (id) => document.getElementById(id);
  const content = (form) => {
    const data = new FormData(form);
    data.delete("filter"); // suit la liste, pas la saisie
    return new URLSearchParams(data).toString();
  };
  let initial = "";

  const dirty = () => {
    const form = byId("traitement");
    if (!form) return false;
    return byId("constat").hasAttribute("data-refused") || content(form) !== initial;
  };

  const ready = () => {
    const form = byId("traitement");
    initial = form ? content(form) : "";
    // Les filtres, hors de la zone remplacée, visent le constat affiché.
    byId("filtres").action = byId("constat").dataset.here;
    byId("filtres").querySelector("a").href = byId("constat").dataset.here;
  };

  const reveal = () => {
    const current = document.querySelector("#liste [aria-current]");
    if (!current) return;
    const box = byId("liste").parentElement;
    const [item, frame] = [current.getBoundingClientRect(), box.getBoundingClientRect()];
    if (item.top < frame.top) box.scrollTop += item.top - frame.top;
    else if (item.bottom > frame.bottom) box.scrollTop += item.bottom - frame.bottom;
  };

  const failed = () => {
    byId("echec").hidden = false;
    byId("echec").scrollIntoView({ block: "center" });
  };

  document.addEventListener("htmx:confirm", (event) => {
    const leaves = event.detail.target.id === "constat" && event.target.id !== "traitement";
    if (leaves && dirty() && !window.confirm(byId("atelier").dataset.unsaved)) {
      event.preventDefault();
    }
  });
  document.addEventListener("htmx:configRequest", (event) => {
    if (event.target.id === "filtres") event.detail.path = byId("constat").dataset.here;
  });
  document.addEventListener("htmx:beforeSwap", (event) => {
    const { target, serverResponse } = event.detail;
    if (!serverResponse.includes(`id="${target.id}"`)) {
      if (event.detail.xhr.status !== 204) failed(); // page d'erreur : garder la saisie
      event.detail.shouldSwap = false;
    }
  });
  document.addEventListener("htmx:afterSettle", (event) => {
    if (!byId("constat")) return;
    byId("echec").hidden = true;
    if (event.detail.target?.id !== "liste") {
      ready();
      byId("constat").querySelector("h2").focus({ preventScroll: true });
    }
    reveal();
  });
  document.addEventListener("htmx:historyRestore", () => byId("constat") && ready());
  document.addEventListener("htmx:sendError", failed);
  window.addEventListener("beforeunload", (event) => {
    if (dirty()) event.preventDefault();
  });
  ready();
  reveal();
})();
