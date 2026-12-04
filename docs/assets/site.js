function connectFilter(controls) {
  const list = document.querySelector('[data-filter-list][data-scope="' + controls.dataset.scope + '"]');
  if (!list) return;
  const search = controls.querySelector("[data-query]");
  const category = controls.querySelector("[data-category]");
  const status = controls.querySelector("[data-results]");
  const groups = Array.from(list.querySelectorAll("[data-filter-group]"));
  const items = Array.from(list.querySelectorAll("[data-filter-item]"));
  const records = items.map(item => ({
    item,
    group: item.closest("[data-filter-group]").dataset.filterGroup,
    words: (item.textContent + " " + (item.dataset.keywords || "")).toLowerCase()
  }));
  function update() {
    const terms = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    const selected = category ? category.value : "";
    let shown = 0;
    for (const record of records) {
      record.item.hidden = Boolean(selected && record.group !== selected) ||
        !terms.every(term => record.words.includes(term));
      if (!record.item.hidden) shown += 1;
    }
    for (const group of groups) {
      group.hidden = !group.querySelector("[data-filter-item]:not([hidden])");
    }
    list.querySelector("[data-no-results]").hidden = shown !== 0;
    status.textContent = shown === items.length ? shown + " " + list.dataset.noun + "s" :
      shown + " of " + items.length + " " + list.dataset.noun + "s";
  }
  controls.hidden = false;
  search.addEventListener("input", update);
  if (category) category.addEventListener("change", update);
  update();
}
document.querySelectorAll("[data-filter-controls]").forEach(connectFilter);

const tablist = document.querySelector("[data-tablist]");
if (tablist) {
  const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
  function select(index, focus) {
    tabs.forEach((tab, i) => {
      tab.setAttribute("aria-selected", String(i === index));
      tab.tabIndex = i === index ? 0 : -1;
      document.getElementById(tab.getAttribute("aria-controls")).hidden = i !== index;
    });
    if (focus) tabs[index].focus();
  }
  tabs.forEach((tab, i) => {
    tab.addEventListener("click", () => select(i, false));
    tab.addEventListener("keydown", event => {
      const next = {
        ArrowLeft: (i + tabs.length - 1) % tabs.length,
        ArrowRight: (i + 1) % tabs.length,
        ArrowUp: (i + tabs.length - 1) % tabs.length,
        ArrowDown: (i + 1) % tabs.length,
        Home: 0,
        End: tabs.length - 1
      }[event.key];
      if (next !== undefined) {
        event.preventDefault();
        select(next, true);
      }
    });
  });
  tablist.hidden = false;
}

const gallery = document.querySelector("[data-gallery-dialog]");
if (gallery && typeof gallery.showModal === "function") {
  const full = gallery.querySelector("img");
  const caption = gallery.querySelector("#screenshot-title");
  document.querySelectorAll("[data-lightbox]").forEach(link => {
    link.addEventListener("click", event => {
      if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      full.src = link.href;
      full.alt = link.querySelector("img").alt;
      caption.textContent = link.dataset.caption;
      gallery.showModal();
    });
  });
  gallery.addEventListener("click", event => {
    if (event.target !== gallery) return;
    const rect = gallery.getBoundingClientRect();
    if (event.clientX < rect.left || event.clientX > rect.right ||
        event.clientY < rect.top || event.clientY > rect.bottom) gallery.close();
  });
}
const copyStatus = document.querySelector("[data-copy-status]");
if (copyStatus && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
  document.querySelectorAll("[data-copy]").forEach(button => {
    button.hidden = false;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(button.dataset.copy);
        copyStatus.textContent = "SHA-256 copied.";
        button.textContent = "Copied";
        window.setTimeout(() => { button.textContent = "Copy"; }, 1800);
      } catch {
        copyStatus.textContent = "Select the displayed checksum to copy it manually.";
      }
    });
  });
}

function openLinkedDetails() {
  if (!location.hash) return;
  let id;
  try { id = decodeURIComponent(location.hash.slice(1)); }
  catch { return; }
  const item = document.getElementById(id);
  if (item && item.tagName === "DETAILS") item.open = true;
}
openLinkedDetails();
window.addEventListener("hashchange", openLinkedDetails);
