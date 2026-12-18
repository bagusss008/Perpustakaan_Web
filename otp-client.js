// Client helper untuk verifikasi OTP email gratis via Google Apps Script Web App.
(function () {
  function getOtpEndpoint() {
    const url =
      typeof window.otpWebAppUrl === "string" ? window.otpWebAppUrl.trim() : "";
    if (!url || url.startsWith("ISI_")) {
      throw new Error(
        "URL layanan OTP belum diatur. Isi window.otpWebAppUrl di firebase-config.js (lihat OTP_FREE_SETUP.md)."
      );
    }
    return url;
  }

  async function callOtpApi(payload) {
    const endpoint = getOtpEndpoint();
    let response;
    try {
      // Gunakan text/plain agar menjadi CORS simple request (tanpa preflight OPTIONS)
      // sehingga langsung diterima oleh Google Apps Script Web App.
      response = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "text/plain;charset=utf-8",
        },
        body: JSON.stringify(payload),
        redirect: "follow",
      });
    } catch (networkError) {
      console.error("Gagal menghubungi layanan OTP:", networkError);
      throw new Error(
        "Tidak bisa menghubungi layanan OTP. Periksa koneksi internet dan pastikan Web App Apps Script sudah di-deploy dengan akses 'Siapa saja (Anyone)'."
      );
    }

    const text = await response.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch (parseError) {
      console.error("Respons layanan OTP bukan JSON:", text.slice(0, 300));
      throw new Error(
        "Respons layanan OTP tidak valid. Pastikan URL di firebase-config.js berakhiran /exec dan akses Web App disetel ke 'Siapa saja (Anyone)'."
      );
    }

    if (!response.ok || !data || data.ok !== true) {
      throw new Error(
        (data && data.error) || "Permintaan OTP gagal diproses. Coba lagi."
      );
    }

    return data;
  }

  window.rakCeriaOtp = {
    async send(email) {
      return callOtpApi({ action: "send", email });
    },
    async verify(email, code) {
      return callOtpApi({ action: "verify", email, code });
    },
  };
})();
