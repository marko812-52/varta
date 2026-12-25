/* Облік роботи за номером у конкретній версії звіту. */
(() => {
  "use strict";
  const empty = {status:"open", owner:"unassigned"};
  window.VartaReview = (root, report, {h, api, refresh, reset}) => {
    const {t:tr} = window.VartaLocale;
    const states = {open:tr("Відкрита", "Open"), progress:tr("У роботі", "In progress"), recheck:tr("Повторити перевірку", "Retest"), accepted:tr("Ризик прийнято", "Risk accepted")};
    const owners = {unassigned:tr("Не призначено", "Unassigned"), developer:tr("Розробник", "Developer"), operations:tr("Адміністратор", "Administrator"), owner:tr("Власник", "Owner")};
    root.replaceChildren();
    if (!report.findings.length) return null;
    let saved = report.review;
    let busy = false;
    const tasks = new Map((saved?.items || []).map(({index,status,owner}) => [index,{status,owner}]));
    const items = () => Array.from(tasks, ([index, task]) => ({index,...task})).sort((a,b) => a.index-b.index);
    const serialize = () => JSON.stringify(items());
    let previous = serialize();
    const dirty = () => previous !== serialize();
    function select(title, values, current, onChange) {
      const field = h("select", {"aria-label":title, onchange:e => onChange(e.target.value)},
        Object.entries(values).map(([value,text]) => h("option", {value, selected:value===current}, text)));
      return field;
    }
    const search = h("input", {type:"search", placeholder:tr("Назва, код, CWE, місце", "Title, code, CWE or location"), maxlength:180,
      "aria-label":tr("Пошук знахідок", "Search findings"), autocomplete:"off", spellcheck:"false", oninput:refresh});
    const stateFilter = select(tr("Фільтр за станом", "Filter by status"), {"":tr("Усі стани", "All statuses"), ...states}, "", refresh);
    const ownerFilter = select(tr("Фільтр за роллю", "Filter by role"), {"":tr("Усі ролі", "All roles"), ...owners}, "", refresh);
    const message = h("span", {role:"status", class:"muted"});
    const count = h("strong", {"aria-live":"polite"});
    const save = h("button", {type:"button", class:"primary", onclick:commit}, tr("Зберегти зміни", "Save changes"));
    const clear = h("button", {type:"button", onclick:() => {
      if (confirm(tr("Скинути всі стани й ролі цього звіту? Щоб видалити їх із ПК, збережіть зміни.", "Reset all statuses and roles in this report? Save the changes to remove them from this PC."))) {
        tasks.clear();
        update();
        reset();
      }
    }}, tr("Скинути позначки", "Reset labels"));
    function update(note) {
      save.disabled = busy || !dirty();
      clear.disabled = busy || !tasks.size;
      message.textContent = note || (dirty() ? tr("Є незбережені зміни", "Unsaved changes") : (tasks.size ? tr("Збережено на ПК", "Saved on this PC") : ""));
    }
    async function commit() {
      if (busy || !dirty()) return;
      busy = true;
      const body = {version:saved.version, revision:saved.revision, items:items()};
      update(tr("Збереження…", "Saving…"));
      let error;
      try {
        saved = await api("/api/personal/reviews/" + encodeURIComponent(report.scan_id), {method:"POST",body});
        report.review = saved;
        previous = JSON.stringify(body.items);
      } catch (e) {
        error = tr("Зміни не збережено. ", "Changes not saved. ") + e.message;
      } finally {
        busy = false;
        update(error || (dirty() ? "" : tr("Збережено на ПК", "Saved on this PC")));
      }
    }
    // У CSV потрапляють лише номери й фіксовані категорії. Цілей та доказів у ньому немає.
    function download() {
      const lines = ["number,severity,evidence,status,role"];
      report.findings.forEach((f,i) => {
        const {owner,status} = tasks.get(i+1) || empty;
        const severity = ["critical","high","medium","low","info"].includes(f.severity) ? f.severity : "unknown";
        const level = ["detected","confirmed","proven"].includes(f.evidence_level) ? f.evidence_level : "unknown";
        lines.push([i+1,severity,level,Object.hasOwn(states,status) ? status : "open",
          Object.hasOwn(owners,owner) ? owner : "unassigned"].join(","));
      });
      const href = URL.createObjectURL(new Blob([lines.join("\r\n")+"\r\n"], {type:"text/csv;charset=utf-8"}));
      h("a", {href,download:"varta-tasks.csv"}).click();
      setTimeout(() => URL.revokeObjectURL(href), 15000);
    }
    function row(index) {
      if (!saved) return null;
      const current = tasks.get(index) || empty;
      const change = key => value => {
        const task = {...(tasks.get(index) || empty), [key]:value};
        if (task.status === empty.status && task.owner === empty.owner) tasks.delete(index);
        else tasks.set(index,task);
        update();
        if (stateFilter.value || ownerFilter.value) refresh();
      };
      return h("div", {class:"work-fields"},
        h("label", {}, tr("Стан ", "Status "), select(tr("Стан знахідки ", "Status of finding ")+index, states, current.status, change("status"))),
        h("label", {}, tr("Роль ", "Role "), select(tr("Роль для знахідки ", "Role for finding ")+index, owners, current.owner, change("owner"))),
        h("button", {type:"button", onclick:() => root.scrollIntoView({block:"center"})}, tr("До реєстру ↑", "Back to tracker ↑")));
    }
    root.append(h("section", {class:"card work-panel"},
      h("div", {class:"work-fields"}, h("h3", {}, saved ? tr("Реєстр виправлень", "Remediation tracker") : tr("Пошук у звіті", "Search report")), count),
      saved && h("p", {class:"muted"}, tr("Виберіть стан і відповідальну роль у картці знахідки. Позначки зберігаються на цьому ПК окремо від звіту й не змінюють оцінки.", "Choose the status and role on each finding. Labels are saved locally and do not affect the report or its score.")),
      report.review_unavailable && h("p", {class:"note"}, tr("Реєстр недоступний. Звіт відкрито для читання.", "Tracker unavailable. This report is read only.")),
      h("div", {class:"work-fields"}, search, saved && stateFilter, saved && ownerFilter,
        h("button", {type:"button", onclick:reset}, tr("Усі знахідки", "All findings"))),
      saved && h("div", {class:"work-fields"}, save, clear,
        h("button", {type:"button", onclick:download, title:tr("Усі номери, рівні ризику й доказу, стани та ролі без цілей і текстів", "All finding numbers, severity, evidence levels, statuses and roles without targets or descriptions")}, tr("Реєстр CSV", "Export CSV")), message)));
    update();
    return {row, dirty, reset:() => { search.value = stateFilter.value = ownerFilter.value = ""; },
      total:n => { count.textContent = tr("За фільтрами ", "Matching ") + n + tr(" із ", " of ") + report.findings.length; },
      matches:(f,n) => {
        const task = tasks.get(n) || empty;
        if ((stateFilter.value && stateFilter.value !== task.status) || (ownerFilter.value && ownerFilter.value !== task.owner)) return false;
        const query = search.value.trim().toLowerCase();
        return !query || [f.code,f.title,f.summary,f.location,f.category,...(f.classification.cwe || [])]
          .some(v => String(v ?? "").toLowerCase().includes(query));
      }};
  };
})();
