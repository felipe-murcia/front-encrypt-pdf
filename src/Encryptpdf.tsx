import React, { useState } from "react";
import type { ChangeEvent } from "react";
import forge from "node-forge";

export default function EncryptPdf() {
  // 👇 Se tipa el estado como File o null
  const [file, setFile] = useState<File | null>(null);
  const [publicPem, setPublicPem] = useState<string>("");
  const [encryptedBlob, setEncryptedBlob] = useState<Blob | null>(null);

  // Leer archivo PDF
  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      setFile(e.target.files[0]);
    }
  };

  // Leer PEM desde textarea
  const handlePublicKeyChange = (e: ChangeEvent<HTMLTextAreaElement>) => {
    setPublicPem(e.target.value);
  };

  // Convertir ArrayBuffer -> bytes Forge
  const arrayBufferToBytes = (buffer: ArrayBuffer): string => {
    return String.fromCharCode.apply(null, Array.from(new Uint8Array(buffer)));
  };

  const arrayBufferToBytes2 = (buffer: ArrayBuffer): string => {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    const chunkSize = 0x8000; // 32 KB

    for (let i = 0; i < bytes.length; i += chunkSize) {
      const chunk = bytes.subarray(i, i + chunkSize);
      binary += String.fromCharCode.apply(null, Array.from(chunk));
    }
    return binary;
  };

  // Función principal de cifrado
  const handleEncrypt = async () => {
    if (!file || !publicPem) {
      alert("Selecciona un PDF y pega la llave pública PEM.");
      return;
    }

    console.log('Siguiente proceso')

    // ✅ Ahora file es File, por lo tanto .arrayBuffer() existe
    const arrayBuffer = await file.arrayBuffer();
    const pdfBytes = arrayBufferToBytes2(arrayBuffer);
    //const pdfBytes = new Uint8Array(await file.arrayBuffer());
    //const pdfBinary = forge.util.binary.raw.encode(pdfBytes);


    // 1. Generar clave AES aleatoria (16 bytes = AES-128)
    const aesKey = forge.random.getBytesSync(16);
    const iv = forge.random.getBytesSync(16);

    // 2. Cifrar PDF con AES
    const cipher = forge.cipher.createCipher("AES-CBC", aesKey);
    cipher.start({ iv });
    cipher.update(forge.util.createBuffer(pdfBytes));
    //cipher.update(forge.util.createBuffer(pdfBinary));
    cipher.finish();
    const encryptedPdfBytes = cipher.output.getBytes();

    // 3. Importar llave pública PEM
    const publicKey = forge.pki.publicKeyFromPem(publicPem);

    // 4. Cifrar clave AES con RSA-OAEP (SHA-256)
    const encryptedAesKey = publicKey.encrypt(aesKey, "RSA-OAEP", {
      md: forge.md.sha256.create(),
    });

    // 5. Crear objeto JSON cifrado
    const payload = {
      encryptedKey: forge.util.encode64(encryptedAesKey),
      iv: forge.util.encode64(iv),
      encryptedPdf: forge.util.encode64(encryptedPdfBytes),
    };

    // 6. Crear blob descargable
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    setEncryptedBlob(blob);
  };

  // Descargar el archivo cifrado
  const handleDownload = () => {
    if (!encryptedBlob) return;
    const link = document.createElement("a");
    link.href = URL.createObjectURL(encryptedBlob);
    link.download = "encrypted_pdf.json";
    link.click();
  };

  return (
    <div style={{ maxWidth: 600, margin: "auto", textAlign: "center" }}>
      <h2>Cifrar PDF con llave pública PEM</h2>

      <input type="file" accept="application/pdf" onChange={handleFileChange} />
      <br /><br />

      <textarea
        rows={6}
        cols={60}
        placeholder="Pega aquí tu llave pública PEM"
        onChange={handlePublicKeyChange}
      />
      <br /><br />

      <button onClick={handleEncrypt}>Cifrar PDF</button>
      <br /><br />

      {encryptedBlob && (
        <button onClick={handleDownload}>Descargar PDF cifrado</button>
      )}
    </div>
  );
}
