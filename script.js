// ====================================================
// CONTROL DEL MENÚ DE PESTAÑAS
// ====================================================
function abrirHerramienta(idHerramienta) {
    const herramientas = document.querySelectorAll('.herramienta');
    herramientas.forEach(h => h.classList.remove('activa'));

    const botones = document.querySelectorAll('.menu-pestanas button');
    botones.forEach(b => b.classList.remove('activo'));

    document.getElementById(idHerramienta).classList.add('activa');
    document.getElementById('btn-' + idHerramienta).classList.add('activo');
}

// ====================================================
// 0. LÓGICA DE INFILTRACIÓN (RED)
// ====================================================
function generarComandosRed() {
    let usuario = document.getElementById("inputUserRed").value.trim();
    let ip = document.getElementById("inputIPRed").value.trim();

    if (!usuario || !ip) {
        alert("¡Falta información! Pon tu usuario y la IP del servidor.");
        return;
    }

    let ssh = `ssh ${usuario}@${ip}`;
    let scpDescarga = `scp ${usuario}@${ip}:*.cif .\nscp ${usuario}@${ip}:*.pem .`;

    document.getElementById("cmdSSH").value = ssh;
    document.getElementById("cmdSCPDescarga").value = scpDescarga;
    
    document.getElementById("contenedorRed").style.display = "block";
}

// ====================================================
// 1. LÓGICA DEL IDENTIFICADOR DE HASHES
// ====================================================
function analizarHash() {
    let hash = document.getElementById("inputHash").value.trim();
    let resultadoDiv = document.getElementById("resultadoHash");
    let tipoSpan = document.getElementById("tipoHash");
    let comandoInput = document.getElementById("comandoGenerado");

    let esHexadecimal = /^[0-9a-fA-F]+$/.test(hash);

    if (hash === "") { alert("Pega un hash primero."); return; }
    if (!esHexadecimal) { alert("El hash tiene símbolos inválidos."); return; }

    let tipo = "Desconocido";
    let comandoBase = "";
    
    switch(hash.length) {
        case 32: tipo = "MD5"; comandoBase = "md5sum"; break;
        case 40: tipo = "SHA-1"; comandoBase = "sha1sum"; break;
        case 56: tipo = "SHA-224"; comandoBase = "sha224sum"; break;
        case 64: tipo = "SHA-256"; comandoBase = "sha256sum"; break;
        case 96: tipo = "SHA-384"; comandoBase = "sha384sum"; break;
        case 128: tipo = "SHA-512"; comandoBase = "sha512sum"; break;
        default: alert("Longitud no reconocida (" + hash.length + ")"); return;
    }

    tipoSpan.textContent = tipo + ` (${hash.length} caracteres)`;
    comandoInput.value = `${comandoBase} *.cif | grep "${hash}"`;
    resultadoDiv.style.display = "block";
    comandoInput.select();
}

// ====================================================
// 2. LÓGICA DEL GENERADOR OPENSSL
// ====================================================
function generarComandoOpenSSL() {
    let archExamen = document.getElementById("inputExamen").value.trim();
    let archLlave = document.getElementById("inputLlave").value.trim();
    let archVector = document.getElementById("inputVector").value.trim();
    let algoritmo = document.getElementById("algoritmoCifrado").value; 

    if (!archExamen || !archLlave || !archVector) {
        alert("¡Alto ahí! Llena los nombres de los 3 archivos."); return;
    }

    let comandoFinal = `openssl enc -d ${algoritmo} -in ${archExamen} -out examen.txt -K $(cat ${archLlave}) -iv $(cat ${archVector})`;
    
    let contenedor = document.getElementById("contenedorComandoMaestro");
    let inputComando = document.getElementById("comandoMaestro");

    inputComando.value = comandoFinal;
    contenedor.style.display = "block";
    inputComando.select();
}

// ====================================================
// 3. LÓGICA DEL CIFRADOR MULTI-MÉTODO
// ====================================================
const procesar = (esCifrado) => {
    const texto = document.getElementById("entrada").value;
    const alfabetoCustom = document.getElementById("alfabeto").value; 
    const metodo = document.getElementById("metodo").value;
    const desplazamiento = parseInt(document.getElementById("desplazamiento").value) || 0;
    const n = esCifrado ? desplazamiento : -desplazamiento;
    let resultado = "";

    if (metodo === "cesar_94") resultado = ejecutarCesar94(texto, alfabetoCustom, n);
    else if (metodo === "cesar_27") resultado = ejecutarCesar27(texto, n);
    else if (metodo === "cesar_ascii") resultado = ejecutarCesarASCII(texto, n);
    else resultado = ejecutarAtbash(texto, alfabetoCustom);

    document.getElementById("salida").innerText = resultado;
}

const ejecutarCesar94 = (texto, alfabeto, n) => {
    let salida = ""; const L = alfabeto.length;
    for(let i = 0; i < texto.length; i++) {
        const indice = alfabeto.indexOf(texto[i]);
        if(indice === -1) { salida += texto[i]; continue; }
        salida += alfabeto[((indice + n) % L + L) % L];
    }
    return salida;
}

const ejecutarCesar27 = (texto, n) => {
    let salida = ""; const alf = "abcdefghijklmnñopqrstuvwxyz"; const L = alf.length;
    for(let i = 0; i < texto.length; i++) {
        const char = texto[i]; const charLower = char.toLowerCase();
        const indice = alf.indexOf(charLower);
        if(indice === -1) { salida += char; continue; }
        let nuevaLetra = alf[((indice + n) % L + L) % L];
        salida += (char === char.toUpperCase() && char !== charLower) ? nuevaLetra.toUpperCase() : nuevaLetra;
    }
    return salida;
}

const ejecutarCesarASCII = (texto, n) => {
    let salida = "";
    for(let i = 0; i < texto.length; i++) {
        if(texto[i] === " ") { salida += " "; continue; }
        salida += String.fromCharCode(((texto.charCodeAt(i) + n) % 256 + 256) % 256);
    }
    return salida;
}

const ejecutarAtbash = (texto, alfabeto) => {
    let salida = ""; const L = alfabeto.length;
    for(let i = 0; i < texto.length; i++) {
        const indice = alfabeto.indexOf(texto[i]);
        if(indice === -1) { salida += texto[i]; continue; }
        salida += alfabeto[L - 1 - indice];
    }
    return salida;
}

const descifrarEnMasa = () => {
    const texto = document.getElementById("entrada").value;
    const alfabetoCustom = document.getElementById("alfabeto").value; 
    const metodo = document.getElementById("metodo").value;
    
    if(metodo === "atbash") {
        document.getElementById("salida").innerText = ejecutarAtbash(texto, alfabetoCustom);
        return;
    }

    let mejorPuntaje = -1; let mejorTexto = ""; let mejorDesp = 0; let hist = "";
    let limite = metodo === "cesar_94" ? alfabetoCustom.length : (metodo === "cesar_27" ? 27 : 256);

    for(let i = 1; i <= limite; i++) {
        let txtPrueba = "";
        if(metodo === "cesar_94") txtPrueba = ejecutarCesar94(texto, alfabetoCustom, i);
        else if(metodo === "cesar_27") txtPrueba = ejecutarCesar27(texto, i);
        else txtPrueba = ejecutarCesarASCII(texto, i);

        let ptj = (txtPrueba.match(/[aeiou]/gi) || []).length; 
        if(txtPrueba.toLowerCase().includes("ssh") || txtPrueba.toLowerCase().includes("servidor")) ptj += 100;
        
        hist += `Módulo ${i}: ${txtPrueba}\n`;
        if(ptj > mejorPuntaje) { mejorPuntaje = ptj; mejorTexto = txtPrueba; mejorDesp = i; }
    }

    document.getElementById("salida").innerText = `🌟 COINCIDENCIA (Módulo: ${mejorDesp})\n${mejorTexto}\n\n--- Historial ---\n${hist}`;
}

const copiarResultado = () => {
    let texto = document.getElementById("salida").innerText;
    if(texto.includes("🌟 COINCIDENCIA")) texto = texto.split("\n")[1];
    navigator.clipboard.writeText(texto).then(() => alert("Copiado!"));
}

document.getElementById("metodo").addEventListener("change", (e) => {
    const m = e.target.value;
    document.getElementById("desplazamiento").style.display = m !== "atbash" ? "block" : "none";
    document.getElementById("etiquetaDesplazamiento").style.display = m !== "atbash" ? "block" : "none";
    document.getElementById("alfabeto").style.display = (m === "cesar_94" || m === "atbash") ? "block" : "none";
    document.getElementById("etiquetaAlfabeto").style.display = (m === "cesar_94" || m === "atbash") ? "block" : "none";
});

// ====================================================
// 4. LÓGICA DEL EMPAQUETADO FINAL Y ENVÍO
// ====================================================
function generarComandosEntrega() {
    let matricula = document.getElementById("inputMatricula").value.trim();
    let nomExamen = document.getElementById("inputNombreExamen").value.trim();
    let nomFirma = document.getElementById("inputNombreFirma").value.trim();

    // Jalamos el usuario y la IP desde la Pestaña 0
    let usuario = document.getElementById("inputUserRed").value.trim() || "USUARIO";
    let ip = document.getElementById("inputIPRed").value.trim() || "IP_SERVIDOR";

    if (!matricula || !nomExamen || !nomFirma) {
        alert("Llena todos los campos de esta pestaña."); return;
    }

    let bloqueComandos = 
`echo "${matricula}" > matricula.txt
openssl rsautl -encrypt -pubin -inkey publicaprofe.pem -in matricula.txt -out matricula.cif
mv examen.txt ${nomExamen}
openssl dgst -sha384 -sign privada.pem -out ${nomFirma} ${nomExamen}
ls -l`;

    // Comando SCP final armado con tus propios nombres y los datos del profe
    let scpSubida = `scp ${nomExamen} ${nomFirma} matricula.cif ${usuario}@${ip}:`;

    let contenedor = document.getElementById("contenedorComandosEntrega");
    document.getElementById("comandosEntrega").value = bloqueComandos;
    document.getElementById("cmdSCPSubida").value = scpSubida;
    
    contenedor.style.display = "block";
}