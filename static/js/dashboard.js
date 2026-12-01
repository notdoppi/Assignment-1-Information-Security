(() => {
    "use strict";

    const categoryOptions = {
        id_card: {
            accept: ".png,.jpg,.jpeg",
            help: "Pilih gambar scan identitas atau asuransi (PNG atau JPEG)."
        },
        document: {
            accept: ".pdf,.doc,.docx,.xls,.xlsx",
            help: "Pilih berkas PDF, dokumen Word, atau spreadsheet Excel."
        },
        video: {
            accept: ".mp4",
            help: "Pilih berkas video MP4 kesehatan."
        }
    };

    let currentIdCardMode = "form";

    function showModal(modalEl) {
        if (!modalEl) return;
        if (window.bootstrap && window.bootstrap.Modal) {
            try {
                const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
                modal.show();
                return;
            } catch (err) {
                console.warn("Bootstrap modal error, falling back:", err);
            }
        }
        // Fallback vanilla modal display
        modalEl.classList.add("show");
        modalEl.style.display = "block";
        modalEl.removeAttribute("aria-hidden");
        modalEl.setAttribute("aria-modal", "true");
        document.body.classList.add("modal-open");
        let backdrop = document.getElementById("custom-modal-backdrop");
        if (!backdrop) {
            backdrop = document.createElement("div");
            backdrop.id = "custom-modal-backdrop";
            backdrop.className = "modal-backdrop fade show";
            document.body.appendChild(backdrop);
        }
    }

    function hideModal(modalEl) {
        if (!modalEl) return;
        if (window.bootstrap && window.bootstrap.Modal) {
            try {
                const inst = bootstrap.Modal.getInstance(modalEl);
                if (inst) {
                    inst.hide();
                    return;
                }
            } catch (err) {}
        }
        modalEl.classList.remove("show");
        modalEl.style.display = "none";
        modalEl.setAttribute("aria-hidden", "true");
        modalEl.removeAttribute("aria-modal");
        document.body.classList.remove("modal-open");
        const backdrop = document.getElementById("custom-modal-backdrop");
        if (backdrop) backdrop.remove();
        document.querySelectorAll(".modal-backdrop").forEach(el => el.remove());
    }

    window.onCategoryChanged = function(category) {
        const idCardModePills = document.getElementById("idCardModePills");
        const ktpFormWrap = document.getElementById("ktpPersonalDataFormWrap");
        const standardUploadWrap = document.getElementById("standardFileUploadWrap");
        const hiddenCategory = document.getElementById("standard_file_type_input");
        const fileInput = document.getElementById("file");
        const fileHelp = document.getElementById("file-help");

        if (hiddenCategory) {
            hiddenCategory.value = category;
        }

        const option = categoryOptions[category];
        if (option && fileInput && fileHelp) {
            fileInput.accept = option.accept;
            fileHelp.textContent = option.help;
        }

        if (category === "id_card") {
            if (idCardModePills) idCardModePills.classList.remove("d-none");
            if (currentIdCardMode === "form") {
                if (ktpFormWrap) ktpFormWrap.classList.remove("d-none");
                if (standardUploadWrap) standardUploadWrap.classList.add("d-none");
            } else {
                if (ktpFormWrap) ktpFormWrap.classList.add("d-none");
                if (standardUploadWrap) standardUploadWrap.classList.remove("d-none");
            }
        } else {
            if (idCardModePills) idCardModePills.classList.add("d-none");
            if (ktpFormWrap) ktpFormWrap.classList.add("d-none");
            if (standardUploadWrap) standardUploadWrap.classList.remove("d-none");
        }
    };

    window.switchIdCardMode = function(mode) {
        currentIdCardMode = mode;
        const btnForm = document.getElementById("btnModeKtpForm");
        const btnUpload = document.getElementById("btnModeKtpUpload");
        const ktpFormWrap = document.getElementById("ktpPersonalDataFormWrap");
        const standardUploadWrap = document.getElementById("standardFileUploadWrap");

        if (mode === "form") {
            if (btnForm) btnForm.classList.add("active");
            if (btnUpload) btnUpload.classList.remove("active");
            if (ktpFormWrap) ktpFormWrap.classList.remove("d-none");
            if (standardUploadWrap) standardUploadWrap.classList.add("d-none");
        } else {
            if (btnForm) btnForm.classList.remove("active");
            if (btnUpload) btnUpload.classList.add("active");
            if (ktpFormWrap) ktpFormWrap.classList.add("d-none");
            if (standardUploadWrap) standardUploadWrap.classList.remove("d-none");
        }
    };

    window.togglePasswordVisibility = function(inputId) {
        const input = document.getElementById(inputId);
        if (!input) return;
        input.type = input.type === "password" ? "text" : "password";
    };

    window.openDecryptModal = function(fileId, fileName, algorithm) {
        const modalEl = document.getElementById("decryptViewModal");
        if (!modalEl) {
            console.error("Modal element #decryptViewModal not found!");
            return;
        }

        const idField = document.getElementById("decryptTargetFileId");
        if (idField) idField.value = fileId;

        const nameField = document.getElementById("decryptFileName");
        if (nameField) nameField.textContent = fileName || "Berkas Terenkripsi";

        const passField = document.getElementById("decryptPasswordInput");
        if (passField) passField.value = "";

        const errEl = document.getElementById("decryptErrorMessage");
        if (errEl) {
            errEl.textContent = "";
            errEl.classList.add("d-none");
        }

        const directForm = document.getElementById("directDownloadForm");
        if (directForm) {
            directForm.action = "/decrypt/" + encodeURIComponent(fileId);
        }

        const authSection = document.getElementById("decryptAuthSection");
        if (authSection) authSection.classList.remove("d-none");

        const resultSection = document.getElementById("decryptResultSection");
        if (resultSection) resultSection.classList.add("d-none");

        showModal(modalEl);
    };

    window.resetDecryptModal = function() {
        const authSection = document.getElementById("decryptAuthSection");
        if (authSection) authSection.classList.remove("d-none");

        const resultSection = document.getElementById("decryptResultSection");
        if (resultSection) resultSection.classList.add("d-none");

        const passField = document.getElementById("decryptPasswordInput");
        if (passField) passField.value = "";
    };

    window.handleDecryptViewSubmit = function(e) {
        if (e && e.preventDefault) e.preventDefault();
        const fileId = document.getElementById("decryptTargetFileId").value;
        const password = document.getElementById("decryptPasswordInput").value;
        const csrfToken = document.getElementById("decryptCsrfToken").value;
        const errEl = document.getElementById("decryptErrorMessage");
        const btnSubmit = document.getElementById("btnSubmitDecrypt");

        if (!password) {
            if (errEl) {
                errEl.textContent = "Masukkan password enkripsi terlebih dahulu.";
                errEl.classList.remove("d-none");
            }
            return;
        }

        if (errEl) errEl.classList.add("d-none");
        const originalBtnHtml = btnSubmit ? btnSubmit.innerHTML : "";
        if (btnSubmit) {
            btnSubmit.disabled = true;
            btnSubmit.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>Mendekripsi...';
        }

        const formData = new FormData();
        formData.append("csrf_token", csrfToken);
        formData.append("password", password);

        fetch("/decrypt-view/" + encodeURIComponent(fileId), {
            method: "POST",
            body: formData,
            headers: {
                "X-Requested-With": "XMLHttpRequest"
            }
        })
        .then(async (response) => {
            const data = await response.json();
            if (!response.ok) {
                throw new Error(data.message || "Gagal mendekripsi berkas.");
            }
            return data;
        })
        .then((res) => {
            const passPass = document.getElementById("downloadPasswordPass");
            if (passPass) passPass.value = password;

            const badgeAlgo = document.getElementById("decryptedAlgoBadge");
            if (badgeAlgo) badgeAlgo.textContent = "Algoritma: " + res.algorithm;

            const contentArea = document.getElementById("decryptedContentArea");
            if (!contentArea) return;
            contentArea.innerHTML = "";

            if (res.is_ktp && res.data) {
                const d = res.data;
                const alamat = d.alamat || {};
                const asuransi = d.asuransi || {};

                contentArea.innerHTML = `
                    <div class="ktp-card-wrap">
                      <div class="ktp-card-ui">
                        <div class="ktp-watermark">INDONESIA</div>
                        <div class="ktp-header-ui">
                          REPUBLIK INDONESIA<br>
                          <span class="small fw-bold">PROVINSI ${(alamat.provinsi || 'JAWA TIMUR').toUpperCase()}</span><br>
                          <span class="small fw-semibold">${(alamat.kabupaten_kota || 'SURABAYA').toUpperCase()}</span>
                        </div>

                        <div class="ktp-nik-box">
                          NIK : ${escapeHtml(d.nik)}
                        </div>

                        <div class="row align-items-start g-3">
                          <div class="col-8">
                            <table class="ktp-table-data table-borderless w-100">
                              <tr>
                                <td style="width:130px">Nama</td>
                                <td>: <strong>${escapeHtml(d.nama_lengkap || '')}</strong></td>
                              </tr>
                              <tr>
                                <td>Tempat/Tgl Lahir</td>
                                <td>: ${escapeHtml(d.tempat_lahir || '-')}, ${escapeHtml(d.tanggal_lahir || '-')}</td>
                              </tr>
                              <tr>
                                <td>Jenis Kelamin</td>
                                <td>: ${escapeHtml(d.jenis_kelamin || '-')} &nbsp;&nbsp;&nbsp; Gol. Darah : ${escapeHtml(d.golongan_darah || '-')}</td>
                              </tr>
                              <tr>
                                <td>Alamat</td>
                                <td>: ${escapeHtml(alamat.jalan || '-')}</td>
                              </tr>
                              <tr>
                                <td>&nbsp;&nbsp;RT/RW</td>
                                <td>: ${escapeHtml(alamat.rt_rw || '-')}</td>
                              </tr>
                              <tr>
                                <td>&nbsp;&nbsp;Kel/Desa</td>
                                <td>: ${escapeHtml(alamat.kel_desa || '-')}</td>
                              </tr>
                              <tr>
                                <td>&nbsp;&nbsp;Kecamatan</td>
                                <td>: ${escapeHtml(alamat.kecamatan || '-')}</td>
                              </tr>
                              <tr>
                                <td>Agama</td>
                                <td>: ${escapeHtml(d.agama || '-')}</td>
                              </tr>
                              <tr>
                                <td>Status Perkawinan</td>
                                <td>: ${escapeHtml(d.status_perkawinan || '-')}</td>
                              </tr>
                              <tr>
                                <td>Pekerjaan</td>
                                <td>: ${escapeHtml(d.pekerjaan || '-')}</td>
                              </tr>
                              <tr>
                                <td>Kewarganegaraan</td>
                                <td>: ${escapeHtml(d.kewarganegaraan || 'WNI')}</td>
                              </tr>
                              <tr>
                                <td>Berlaku Hingga</td>
                                <td>: ${escapeHtml(d.masa_berlaku || 'SEUMUR HIDUP')}</td>
                              </tr>
                            </table>
                          </div>

                          <div class="col-4 text-center">
                            <div class="ktp-photo-ui mb-2">
                              ${d.foto_ktp ? `<img src="${d.foto_ktp}" alt="Foto KTP" style="width:100%;height:100%;object-fit:cover">` : `<i class="bi bi-person-fill text-white" style="font-size:4.5rem"></i>`}
                            </div>
                            <div class="small fw-bold text-muted">${escapeHtml(alamat.kabupaten_kota || 'INDONESIA')}</div>
                          </div>
                        </div>

                        ${(asuransi.nomor_kartu || asuransi.penyedia) ? `
                        <div class="ktp-insurance-ui">
                          <div class="d-flex align-items-center gap-2 mb-1">
                            <i class="bi bi-heart-pulse-fill text-danger"></i>
                            <strong>Data Asuransi Terdaftar</strong>
                          </div>
                          <div>Nomor Polis/BPJS: <code>${escapeHtml(asuransi.nomor_kartu || '-')}</code></div>
                          <div>Penyedia Asuransi: <strong>${escapeHtml(asuransi.penyedia || '-')}</strong></div>
                        </div>` : ''}

                        <div class="mt-2 text-end">
                          <span class="badge bg-secondary-subtle text-secondary border px-2 py-1" style="font-size:0.65rem">
                            ${escapeHtml(d.compliance || 'UU No. 27/2022 (UU PDP)')}
                          </span>
                        </div>
                      </div>
                    </div>
                `;
            } else if (res.is_image) {
                contentArea.innerHTML = `
                    <div class="text-center p-3">
                      <img src="${res.data_uri}" alt="Scanned Document" class="img-fluid rounded border shadow-sm" style="max-height:420px">
                      <div class="mt-2 small text-muted">${escapeHtml(res.filename)}</div>
                    </div>
                `;
            } else {
                contentArea.innerHTML = `
                    <div class="alert alert-success border-0 shadow-sm" style="border-radius:12px">
                      <div class="d-flex align-items-center gap-2 mb-1">
                        <i class="bi bi-file-earmark-check-fill fs-5 text-success"></i>
                        <h6 class="fw-bold mb-0">${escapeHtml(res.filename)}</h6>
                      </div>
                      <p class="small text-muted mb-0">
                        Berkas berhasil didekripsi utuh di memori server. Gunakan tombol 'Unduh Berkas' di bawah untuk mengunduh hasil dekripsinya.
                      </p>
                    </div>
                `;
            }

            const authSection = document.getElementById("decryptAuthSection");
            if (authSection) authSection.classList.add("d-none");

            const resultSection = document.getElementById("decryptResultSection");
            if (resultSection) resultSection.classList.remove("d-none");
        })
        .catch((err) => {
            if (errEl) {
                errEl.textContent = err.message || "Password salah atau berkas terkorupsi!";
                errEl.classList.remove("d-none");
            }
        })
        .finally(() => {
            if (btnSubmit) {
                btnSubmit.disabled = false;
                btnSubmit.innerHTML = originalBtnHtml;
            }
        });
    };

    function escapeHtml(text) {
        if (!text) return "";
        return String(text)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    // Event Delegation: Listen for clicks on any "Lihat" button or modal close
    document.addEventListener("click", function(e) {
        // Handle "Lihat" button click
        const btnView = e.target.closest(".btn-decrypt-view");
        if (btnView) {
            e.preventDefault();
            const fileId = btnView.getAttribute("data-file-id");
            const fileName = btnView.getAttribute("data-file-name");
            const algo = btnView.getAttribute("data-file-algo");
            window.openDecryptModal(fileId, fileName, algo);
            return;
        }

        // Handle modal dismiss clicks (buttons with data-bs-dismiss="modal" or close icon)
        const btnClose = e.target.closest('[data-bs-dismiss="modal"]');
        if (btnClose) {
            e.preventDefault();
            const modalEl = document.getElementById("decryptViewModal");
            if (modalEl) hideModal(modalEl);
            return;
        }

        // Handle click on modal backdrop area to close
        if (e.target.id === "decryptViewModal" || e.target.id === "custom-modal-backdrop") {
            const modalEl = document.getElementById("decryptViewModal");
            if (modalEl) hideModal(modalEl);
        }
    });

    // Initialize on load
    function init() {
        const categorySelect = document.getElementById("file_type");
        if (categorySelect) {
            window.onCategoryChanged(categorySelect.value);
        }
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", init);
    } else {
        init();
    }
})();
