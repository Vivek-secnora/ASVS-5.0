$(document).ready(() => {
    let jsonData = [];
    let filteredData = [];
    const selectedItems = [];

    function initializeSelect2() {
        $('select.form-select').each(function () {
            $(this).select2({
                width: '100%',
                dropdownParent: $(this).parent()
            });
        });
    }

    function debounce(func, delay) {
        let timeout;
        return function(...args) {
            clearTimeout(timeout);
            timeout = setTimeout(() => func.apply(this, args), delay);
        };
    }

    async function fetchJSONData() {
        try {
            showLoading(true);
            const response = await fetch("/api/data");
            if (!response.ok) { throw new Error(`HTTP error! status: ${response.status}`); }
            const data = await response.json();
            if (data.error) { throw new Error(data.error); }
            jsonData = data;
            filteredData = jsonData;
            initializeSelect2();
            populateAllDropdowns();
            applyLevelFilter();
            showLoading(false);
        } catch (error) {
            console.error("Error fetching data:", error);
            showToast(`Error fetching data: ${error.message}`, "error");
            showLoading(false);
        }
    }

    function showLoading(isLoading) {
        $("#loading-overlay").css('display', isLoading ? 'flex' : 'none');
    }

    function populateAllDropdowns() {
        populateDropdown("#filter-category", "Category");
        populateDropdown("#filter-sub-category", "Sub Category");
        populateDropdown("#filter-control", "Control");
    }

    function populateDropdown(selector, key) {
        const dropdown = $(selector);
        const currentValue = dropdown.val();
        dropdown.empty().append('<option value="">Select</option>');
        const uniqueValues = [...new Set(filteredData.map(item => item[key]))].filter(Boolean).sort();
        uniqueValues.forEach(value => {
            dropdown.append(`<option value="${value}">${value}</option>`);
        });
        if (currentValue && uniqueValues.includes(currentValue)) {
            dropdown.val(currentValue);
        }
        dropdown.trigger('change.select2');
    }

    function getCurrentSelection() {
        const result = $("#filter-result").val();
        const isSpecialCase = result === "Not Applicable" || result === "Out Of Scope";
        return {
            vulnerabilityName: $("#vulnerability-name").val(), level: $("#level-selection").val(),
            category: $("#filter-category").val(), subCategory: $("#filter-sub-category").val(),
            verificationTopic: $("#filter-verification-topic").val(), control: $("#filter-control").val(),
            result: result,
            description: isSpecialCase ? "N/A" : $("#description-input").val(),
            remediation: isSpecialCase ? "N/A" : $("#remediation-input").val(),
            request: isSpecialCase ? "N/A" : $("#request-input").val(),
            response: isSpecialCase ? "N/A" : $("#response-input").val(),
            severity: isSpecialCase ? "N/A" : $("#severity-selection").val(),
            impact: isSpecialCase ? "N/A" : $("#impact-selection").val(),
            likelihood: isSpecialCase ? "N/A" : $("#likelihood-selection").val(),
            items: filteredData.map(item => ({ ...item, Result: result || item.Result })),
            timestamp: new Date().toISOString(),
        };
    }
  
    function clearAllParameters() {
        $("input[type='text'], textarea").val("");
        $('select.form-select').val(null).trigger('change');
        $("#level-selection").val("L1").trigger('change');
        $("#severity-selection, #impact-selection, #likelihood-selection").val("Low").trigger('change');
        filteredData = jsonData;
        applyLevelFilter();
        enableDisableInputs();
        updateControlClearButtons();
        showToast("All parameters cleared!", "success");
    }

    function controlClear() {
        $("#filter-control, #filter-result, #description-input, #remediation-input, #request-input, #response-input").val("");
        $("#filter-control, #filter-result").trigger('change');
        $("#severity-selection, #impact-selection, #likelihood-selection").val("Low").trigger('change');
        applyCascadingFilters();
        enableDisableInputs();
        showToast("Control fields cleared!", "success");
    }

    function enableDisableInputs() {
        const result = $("#filter-result").val();
        const isSpecialCase = result === "Not Applicable" || result === "Out Of Scope";
        $(".conditional-input").prop("disabled", isSpecialCase).trigger('change.select2');
        $("#severity-likelihood-container").toggle(!isSpecialCase);
    }

    function applyLevelFilter() {
        const selectedLevel = $("#level-selection").val();
        filteredData = jsonData.filter(item => item[selectedLevel] === "Y");
        renderDataList(filteredData);
        populateAllDropdowns();
    }

    function applyCascadingFilters() {
        const selection = getCurrentSelection();
        filteredData = jsonData.filter(item =>
            item[selection.level] === "Y" &&
            (!selection.category || item.Category === selection.category) &&
            (!selection.subCategory || item["Sub Category"] === selection.subCategory) &&
            (!selection.control || item.Control === selection.control)
        );
        renderDataList(filteredData);
        populateAllDropdowns();
    }

    function renderDataList(data) {
        const currentSelection = getCurrentSelection();
        $("#data-list").empty();
        if (data.length === 0) {
            $("#data-list").append('<p style="text-align: center; color: #8A93A5;">No data matching filters.</p>');
            return;
        }
        data.forEach(item => {
            const displayItem = { ...item, Result: currentSelection.result || item.Result || "Not Set" };
            $("#data-list").append(createItemCard(displayItem, currentSelection));
        });
    }

    function renderSelectedItems() {
        $("#selected-items").empty();
        if (selectedItems.length === 0) {
            $("#selected-items").append('<p style="text-align: center; color: #8A93A5;">No items saved yet.</p>');
            return;
        }
        selectedItems.forEach((selection, index) => {
            const selectionContainer = $('<div class="result-card"></div>');
            selectionContainer.append(`
                <div class="result-card-header">
                    <h4>Selection ${index + 1}: ${sanitizeHTML(selection.vulnerabilityName)}</h4>
                    <button class="remove-selection-btn btn-clear" data-index="${index}"><i class="fas fa-trash-alt"></i></button>
                </div>`);
            selection.items.forEach(item => selectionContainer.append(createItemCard(item, selection, true)));
            $("#selected-items").append(selectionContainer);
        });
    }

    function createItemCard(item, selection, isSavedItem = false) {
        const { vulnerabilityName, description, remediation, request, response, severity, impact, likelihood } = selection;
        const result = item.Result || "Not Set";
        const resultClass = {"Pass": "result-pass", "Fail": "result-fail", "Not Applicable": "result-na", "Out Of Scope": "result-oos"}[result] || "result-na";
        const descriptionHTML = (description && description !== 'N/A') ? `<div><h5>Description</h5><div class="detail-box">${sanitizeHTML(description)}</div></div>` : '';
        const remediationHTML = (remediation && remediation !== 'N/A') ? `<div><h5>Remediation</h5><div class="detail-box">${sanitizeHTML(remediation)}</div></div>` : '';
        const requestHTML = (request && request !== 'N/A') ? `<div><h5>Request</h5><div class="detail-box">${sanitizeHTML(request)}</div></div>` : '';
        const responseHTML = (response && response !== 'N/A') ? `<div><h5>Response</h5><div class="detail-box">${sanitizeHTML(response)}</div></div>` : '';
        const severityGridHTML = (severity && severity !== 'N/A')
            ? `<div class="details-grid">
                    <div><h5>Severity</h5><p>${sanitizeHTML(severity)}</p></div>
                    <div><h5>Impact</h5><p>${sanitizeHTML(impact)}</p></div>
                    <div><h5>Likelihood</h5><p>${sanitizeHTML(likelihood)}</p></div>
               </div>`
            : '';
        return `
            <div class="result-card">
                ${isSavedItem ? '' : `<h5>Vulnerability Name</h5><p>${sanitizeHTML(vulnerabilityName) || "Not specified"}</p>`}
                <div class="result-card-grid">
                    <div><h5>Category</h5><p>${item.Category}</p></div>
                    <div><h5>Sub Category</h5><p>${item["Sub Category"]}</p></div>
                </div>
                <h5>Verification Topic</h5><p>${item["Verification Topic"]}</p>
                <h5>Control</h5><p>${item.Control}</p>
                <h5>Verification Description</h5><p>${item["Verification Description"]}</p>
                <h5>Result</h5><p class="${resultClass}">${result}</p>
                ${descriptionHTML} ${remediationHTML} ${requestHTML} ${responseHTML} ${severityGridHTML}
            </div>`;
    }

    function sanitizeHTML(str) { return str ? String(str).replace(/</g, "&lt;").replace(/>/g, "&gt;") : ""; }
    
    function updateControlClearButtons() {
        $("#control-clear-top, #control-clear-bottom").prop("disabled", !$("#filter-category").val());
    }
    
    function updateExportButton() { $("#export-xml-btn").toggle(selectedItems.length > 0); }

    function showToast(message, type = "success") {
        const toast = $("#toast");
        const successColor = '#238636'; // Green
        const errorColor = '#da3633'; // Red
        toast.text(message).css('background-color', type === 'error' ? errorColor : successColor).fadeIn();
        setTimeout(() => toast.fadeOut(), 3000);
    }
    
    const debouncedRender = debounce(() => {
        applyCascadingFilters();
    }, 250);

    // --- Event listeners ---
    $(document).on("change", "select.form-select", function() {
        if ($(this).attr("id") === "filter-result") enableDisableInputs();
        if ($(this).attr("id") === "level-selection") applyLevelFilter(); 
        if ($(this).attr("id") === "filter-sub-category") {
            const subCat = $(this).val();
            const topic = filteredData.find(item => item["Sub Category"] === subCat)?.["Verification Topic"] || "";
            $("#filter-verification-topic").val(topic);
        }
        updateControlClearButtons();
        debouncedRender();
    });
    
    $(document).on("input", ".form-input, .form-textarea", debouncedRender);
    
    $("#clear-parameters-top, #clear-parameters-bottom").click(clearAllParameters);
    $("#control-clear-top, #control-clear-bottom").click(controlClear);

    $("#add-selection-top, #add-selection-bottom").click(() => {
        if (filteredData.length > 0) {
            const required = ["vulnerability-name", "filter-category", "filter-control", "filter-result"];
            const missing = required.filter(id => !$(`#${id}`).val());
            if (missing.length > 0) {
                showToast(`Please fill in required fields: ${missing.map(id => $(`label[for='${id}']`).text().replace('*','')).join(", ")}`, "error");
                return;
            }
            const newSelection = getCurrentSelection();
            selectedItems.push(newSelection);
            renderNewSelection(newSelection, selectedItems.length - 1);
            updateExportButton();
            showToast("Selection saved successfully!", "success");
        }
    });

    function renderNewSelection(selection, index) {
        if (index === 0) { $("#selected-items").empty(); }
        const selectionContainer = $('<div class="result-card"></div>');
        selectionContainer.append(`
            <div class="result-card-header">
                <h4>Selection ${index + 1}: ${sanitizeHTML(selection.vulnerabilityName)}</h4>
                <button class="remove-selection-btn btn-clear" data-index="${index}"><i class="fas fa-trash-alt"></i></button>
            </div>`);
        selection.items.forEach(item => selectionContainer.append(createItemCard(item, selection, true)));
        $("#selected-items").append(selectionContainer);
    }

    $("#clear-selections").click(() => {
        if (selectedItems.length > 0 && confirm("Are you sure you want to clear all saved items?")) {
            selectedItems.length = 0;
            renderSelectedItems(); 
            updateExportButton();
        }
    });

    $("#export-xml-btn").click(() => {
        if (selectedItems.length === 0) { showToast("No saved items to export.", "error"); return; }
        showLoading(true);
        fetch("/api/export/xml", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify(selectedItems),
        })
        .then(response => {
            if (!response.ok) throw new Error("Network response was not ok.");
            return response.blob();
        })
        .then(blob => {
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `owasp_asvs_export_${new Date().toISOString().slice(0, 10)}.xml`;
            document.body.appendChild(a);
            a.click(); a.remove();
            window.URL.revokeObjectURL(url);
            showLoading(false);
        })
        .catch(error => {
            console.error("Error:", error);
            showToast("Error exporting XML.", "error");
            showLoading(false);
        });
    });

    $(document).on("click", ".remove-selection-btn", function() {
        selectedItems.splice($(this).data("index"), 1);
        renderSelectedItems(); 
        updateExportButton();
    });

    // Initialize
    fetchJSONData();
    updateExportButton();
});