//! Phase 3: Cryptographically secure password and passphrase generation + entropy scoring.

use rand::rngs::OsRng;
use rand::Rng;

use crate::config::{MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH};
use crate::error::{AppError, AppResult};
use crate::models::{GeneratedSecret, PassphraseOptions, PasswordOptions, PasswordStrength};

const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const NUMBERS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/~";
const AMBIGUOUS_CHARS: [char; 7] = ['0', 'O', 'o', '1', 'l', 'I', '|'];

const MIN_PASSPHRASE_WORDS: usize = 3;
const MAX_PASSPHRASE_WORDS: usize = 12;

/// Clean offline ASCII lowercase wordlist (Spanish and international words) for passphrases.
/// Contains 560+ distinct, easy-to-type words without diacritics or ambiguous punctuation.
const WORDLIST: &[&str] = &[
    // Nature & weather (64)
    "agua",
    "aire",
    "alba",
    "alga",
    "alto",
    "ancla",
    "arena",
    "astro",
    "aurora",
    "bahia",
    "bambu",
    "barro",
    "brisa",
    "brote",
    "campo",
    "canal",
    "caoba",
    "cauce",
    "cerro",
    "cielo",
    "clima",
    "coral",
    "costa",
    "crater",
    "cumbre",
    "delta",
    "duna",
    "estela",
    "fango",
    "fauna",
    "fiordo",
    "flora",
    "fogata",
    "fronda",
    "fuego",
    "gema",
    "glaciar",
    "golfo",
    "grano",
    "gruta",
    "hielo",
    "hoja",
    "isla",
    "jade",
    "jardin",
    "jungla",
    "lago",
    "lava",
    "llano",
    "lluvia",
    "lodo",
    "loma",
    "luna",
    "marea",
    "monte",
    "musgo",
    "nieve",
    "nube",
    "oasis",
    "oceano",
    "oliva",
    "onda",
    "orilla",
    "ozono",
    // More nature & flora (48)
    "palma",
    "pampa",
    "pantano",
    "parque",
    "pasto",
    "pata",
    "pena",
    "petalo",
    "piedra",
    "pino",
    "playa",
    "pluma",
    "polen",
    "pozo",
    "prado",
    "puma",
    "quebrada",
    "raiz",
    "rama",
    "rayo",
    "recife",
    "ribera",
    "risco",
    "roble",
    "roca",
    "rocio",
    "rosa",
    "salina",
    "sauce",
    "selva",
    "senda",
    "sierra",
    "sol",
    "sombra",
    "surco",
    "tallo",
    "tierra",
    "torre",
    "tronco",
    "trueno",
    "tundra",
    "valle",
    "vapor",
    "vega",
    "viento",
    "volcan",
    "zarza",
    "zonda",
    // Animals (64)
    "abeja",
    "aguila",
    "alce",
    "arana",
    "ardilla",
    "atun",
    "avestruz",
    "avispa",
    "ballena",
    "bisonte",
    "buho",
    "buitre",
    "burro",
    "cabra",
    "caiman",
    "camello",
    "canario",
    "canguro",
    "caracol",
    "castor",
    "cebra",
    "ciervo",
    "cisne",
    "cobra",
    "colibri",
    "condor",
    "conejo",
    "cuervo",
    "delfin",
    "dragon",
    "erizo",
    "faisan",
    "fenix",
    "foca",
    "gacela",
    "gallo",
    "ganso",
    "garza",
    "gato",
    "gorila",
    "grillo",
    "halcon",
    "hiena",
    "hormiga",
    "iguana",
    "jabali",
    "jaguar",
    "jirafa",
    "koala",
    "leon",
    "liebre",
    "lince",
    "llama",
    "lobo",
    "loro",
    "mapache",
    "marmota",
    "mirlo",
    "mono",
    "morsa",
    "nutria",
    "orca",
    "oso",
    "ostra",
    // More animals (32)
    "oveja",
    "panda",
    "pantera",
    "pato",
    "pavo",
    "perro",
    "pez",
    "pichon",
    "pulpo",
    "rana",
    "raton",
    "reno",
    "rincon",
    "salvia",
    "salmon",
    "sapo",
    "serpiente",
    "tapioca",
    "tapir",
    "tejido",
    "tejon",
    "tigre",
    "topo",
    "toro",
    "tortuga",
    "trucha",
    "tucan",
    "urraca",
    "venado",
    "vibora",
    "yegua",
    "zorro",
    // Objects, tools & architecture (80)
    "abaco",
    "acero",
    "aguja",
    "alambre",
    "aldea",
    "alfombra",
    "anillo",
    "antena",
    "arado",
    "arcilla",
    "arco",
    "arpon",
    "aspa",
    "balcon",
    "balde",
    "banco",
    "barco",
    "barril",
    "baston",
    "bateria",
    "baul",
    "biela",
    "bobina",
    "bolsa",
    "bomba",
    "borde",
    "botella",
    "boton",
    "bronce",
    "brujula",
    "cable",
    "cadena",
    "caja",
    "calle",
    "camino",
    "campana",
    "candado",
    "canica",
    "canoe",
    "capota",
    "carbon",
    "carga",
    "carro",
    "carta",
    "casco",
    "casete",
    "cencerro",
    "celda",
    "cerca",
    "cerrojo",
    "cesta",
    "chapa",
    "chispas",
    "cierre",
    "cinta",
    "circulo",
    "clavo",
    "cobre",
    "cofre",
    "cohete",
    "collar",
    "columna",
    "compas",
    "copa",
    "cuerda",
    "cupula",
    "dado",
    "daga",
    "dardo",
    "dique",
    "disco",
    "domo",
    "duela",
    "eje",
    "embudo",
    "enlace",
    "envase",
    "escalon",
    "escudo",
    "esfera",
    // More objects & crafts (80)
    "espejo",
    "espiga",
    "estufa",
    "faro",
    "felpa",
    "fibra",
    "ficha",
    "filtro",
    "flauta",
    "flecha",
    "foco",
    "forja",
    "freno",
    "fuente",
    "funda",
    "galera",
    "gancho",
    "garaje",
    "globo",
    "goma",
    "grada",
    "grifo",
    "guante",
    "guia",
    "hacha",
    "hebilla",
    "helice",
    "hilo",
    "horno",
    "imanes",
    "jarra",
    "jaula",
    "joya",
    "junta",
    "ladrillo",
    "lampara",
    "lanza",
    "lapiz",
    "lata",
    "lazo",
    "lente",
    "letra",
    "libro",
    "lija",
    "linea",
    "linterna",
    "llave",
    "lona",
    "loza",
    "lupa",
    "madera",
    "maleta",
    "malla",
    "mando",
    "manta",
    "mapa",
    "marco",
    "marmol",
    "martillo",
    "mascara",
    "mastil",
    "mazo",
    "mecha",
    "medalla",
    "mesa",
    "metal",
    "metro",
    "molde",
    "molino",
    "moneda",
    "motor",
    "muelle",
    "muro",
    "nudo",
    "obra",
    "orbe",
    "organo",
    "pala",
    "panel",
    "papel",
    // Food & kitchen (64)
    "aceite",
    "ajonjoli",
    "almendra",
    "anana",
    "anis",
    "arroz",
    "avena",
    "azucar",
    "banana",
    "baya",
    "cacao",
    "cafe",
    "caldo",
    "canela",
    "cebada",
    "cereza",
    "cidra",
    "ciruela",
    "coco",
    "crema",
    "curry",
    "datil",
    "durazno",
    "elote",
    "fideo",
    "frambuesa",
    "fresa",
    "fruta",
    "galleta",
    "granada",
    "guayaba",
    "harina",
    "helado",
    "higo",
    "horchata",
    "jengibre",
    "jugo",
    "kiwi",
    "leche",
    "lima",
    "limon",
    "maiz",
    "malta",
    "mango",
    "manzana",
    "melon",
    "menta",
    "miel",
    "mora",
    "naranja",
    "nuez",
    "olivo",
    "oregano",
    "pan",
    "papaya",
    "pasta",
    "pera",
    "pimienta",
    "pistacho",
    "platano",
    "pomelo",
    "queso",
    "romero",
    "sal",
    // Abstract, colors, music & concepts (80)
    "acorde",
    "agil",
    "alegre",
    "alianza",
    "alma",
    "ambito",
    "amparo",
    "animo",
    "aporte",
    "aroma",
    "arte",
    "asombro",
    "atlas",
    "atomo",
    "avance",
    "aventura",
    "azul",
    "balada",
    "banda",
    "bicolor",
    "blanco",
    "bloque",
    "brillo",
    "broma",
    "bucle",
    "calma",
    "cambio",
    "canto",
    "capaz",
    "celeste",
    "centro",
    "chispa",
    "cifra",
    "cima",
    "cincel",
    "claro",
    "clave",
    "codigo",
    "color",
    "cometa",
    "concha",
    "contexto",
    "corona",
    "cosmos",
    "cresta",
    "criterio",
    "cronica",
    "cruce",
    "cuadro",
    "cuarzo",
    "cultura",
    "curva",
    "danza",
    "dato",
    "destello",
    "destino",
    "dialogo",
    "dicha",
    "digno",
    "dosis",
    "dupla",
    "eco",
    "editor",
    "efecto",
    "elipse",
    "emblema",
    "energia",
    "enigma",
    "epoca",
    "equipo",
    "escala",
    "esencia",
    "espacio",
    "estado",
    "estilo",
    "etapa",
    "etica",
    "evento",
    "exito",
    "fabula",
    // More concepts & international words (80)
    "falda",
    "fase",
    "feria",
    "fiesta",
    "figura",
    "firme",
    "flujo",
    "forma",
    "franja",
    "fuerza",
    "fuga",
    "futuro",
    "galaxia",
    "gama",
    "genio",
    "gesto",
    "giro",
    "gloria",
    "gracia",
    "grado",
    "grafito",
    "gris",
    "grupo",
    "guion",
    "habito",
    "haz",
    "heroe",
    "himno",
    "hito",
    "honor",
    "hora",
    "horizonte",
    "huella",
    "humor",
    "icono",
    "ideal",
    "idioma",
    "imagen",
    "impetu",
    "indice",
    "inicio",
    "ingenio",
    "instante",
    "intacto",
    "invierno",
    "iris",
    "jornada",
    "juego",
    "junco",
    "karma",
    "largo",
    "latido",
    "laurel",
    "leyenda",
    "libertad",
    "lienzo",
    "lino",
    "lista",
    "logica",
    "logro",
    "lucero",
    "lujo",
    "lumbre",
    "luz",
    "magia",
    "manto",
    "mar",
    "marcha",
    "margen",
    "matiz",
    "media",
    "melodia",
    "memoria",
    "mente",
    "merito",
    "meta",
    "mirada",
    "mision",
    "mitad",
    "modelo",
    // Final international & tech-friendly set (64)
    "modulo",
    "momento",
    "motivo",
    "mural",
    "musica",
    "nacion",
    "nave",
    "nebula",
    "neon",
    "neto",
    "nexo",
    "nido",
    "nivel",
    "noble",
    "noche",
    "nodo",
    "nombre",
    "norma",
    "norte",
    "nota",
    "noticia",
    "nova",
    "novela",
    "nucleo",
    "numero",
    "objeto",
    "ocio",
    "octavo",
    "oeste",
    "oficio",
    "olimpiada",
    "omega",
    "opera",
    "opcion",
    "orbita",
    "orden",
    "origen",
    "oro",
    "otono",
    "ovalo",
    "oxido",
    "pacto",
    "pagina",
    "paisaje",
    "palacio",
    "pausa",
    "paz",
    "pelicano",
    "pincel",
    "pista",
    "planeta",
    "plata",
    "plaza",
    "pleno",
    "plomo",
    "poema",
    "polar",
    "polvo",
    "portal",
    "portico",
    "posada",
    "potencia",
    "premio",
    "prisma",
    "pradera",
    "proa",
    "pulso",
    "punto",
    "puente",
    "puerto",
    "quietud",
    "quimica",
    "radio",
    "rastro",
    "razon",
    "refugio",
    "regalo",
    "regla",
    "reino",
    "reloj",
    "remo",
    "renacer",
    "reto",
    "ritmo",
    "ronda",
    "rumbo",
    "ruta",
    "sable",
    "salto",
    "sendero",
    "senial",
    "sello",
    "serie",
    "sigilo",
    "signo",
    "silueta",
    "sirena",
    "socalo",
    "sonido",
    "sonrisa",
    "soporte",
    "suelo",
    "sueno",
    "sutil",
    "tabla",
    "taller",
    "tambor",
    "tecla",
    "tejado",
    "templo",
    "tesoro",
    "tiempo",
    "timon",
    "tinta",
    "titulo",
    "tono",
    "tormenta",
    "torneo",
    "trama",
    "trazo",
    "trebol",
    "trigo",
    "trono",
    "tulipan",
    "turista",
    "umbral",
    "union",
    "universo",
    "urna",
    "utopia",
    "vagon",
    "valor",
    "velero",
    "ventana",
    "verano",
    "verdad",
    "verso",
    "vestigio",
    "viaje",
    "vidrio",
    "vigilia",
    "vinilo",
    "violeta",
    "virtud",
    "vision",
    "volante",
    "vuelo",
    "zafiro",
];

fn filter_charset(charset: &str, exclude_ambiguous: bool) -> Vec<char> {
    if exclude_ambiguous {
        charset
            .chars()
            .filter(|c| !AMBIGUOUS_CHARS.contains(c))
            .collect()
    } else {
        charset.chars().collect()
    }
}

/// Evaluates password strength offline with `zxcvbn`, handling empty inputs safely.
pub(crate) fn evaluate_strength(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            score: 0,
            warning: Some("Password is empty.".to_string()),
            suggestions: vec!["Enter a strong password or generate one.".to_string()],
            crack_time_display: "less than a second".to_string(),
        };
    }

    let entropy = zxcvbn::zxcvbn(password, &[]);
    let score = u8::from(entropy.score());
    let (warning, suggestions) = match entropy.feedback() {
        Some(fb) => (
            fb.warning().map(|w| w.to_string()),
            fb.suggestions().iter().map(|s| s.to_string()).collect(),
        ),
        None => (None, Vec::new()),
    };
    let crack_time_display = entropy
        .crack_times()
        .offline_slow_hashing_1e4_per_second()
        .to_string();

    PasswordStrength {
        score,
        warning,
        suggestions,
        crack_time_display,
    }
}

fn fisher_yates_shuffle<T>(slice: &mut [T], rng: &mut OsRng) {
    for i in (1..slice.len()).rev() {
        let j = rng.gen_range(0..=i);
        slice.swap(i, j);
    }
}

/// Generates a cryptographically secure random password with guaranteed coverage
/// of every enabled character set and Fisher-Yates shuffling via `OsRng`.
pub fn generate_password(options: &PasswordOptions) -> AppResult<GeneratedSecret> {
    if !(MIN_PASSWORD_LENGTH..=MAX_PASSWORD_LENGTH).contains(&options.length) {
        return Err(AppError::InvalidInput {
            message: format!(
                "Password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}"
            ),
        });
    }

    let mut sets: Vec<Vec<char>> = Vec::with_capacity(4);
    if options.uppercase {
        sets.push(filter_charset(UPPERCASE, options.exclude_ambiguous));
    }
    if options.lowercase {
        sets.push(filter_charset(LOWERCASE, options.exclude_ambiguous));
    }
    if options.numbers {
        sets.push(filter_charset(NUMBERS, options.exclude_ambiguous));
    }
    if options.symbols {
        sets.push(filter_charset(SYMBOLS, options.exclude_ambiguous));
    }

    sets.retain(|s| !s.is_empty());
    if sets.is_empty() {
        return Err(AppError::InvalidInput {
            message: "At least one character set must be enabled".to_string(),
        });
    }

    let mut pool: Vec<char> = Vec::new();
    for set in &sets {
        for &ch in set {
            if !pool.contains(&ch) {
                pool.push(ch);
            }
        }
    }

    let mut rng = OsRng;
    let mut chars: Vec<char> = Vec::with_capacity(options.length);

    // Guarantee at least one character from each enabled charset.
    for set in &sets {
        let idx = rng.gen_range(0..set.len());
        chars.push(set[idx]);
    }

    // Fill the remainder from the combined pool.
    while chars.len() < options.length {
        let idx = rng.gen_range(0..pool.len());
        chars.push(pool[idx]);
    }

    fisher_yates_shuffle(&mut chars, &mut rng);

    let value: String = chars.into_iter().collect();
    let entropy_bits = (options.length as f64) * (pool.len() as f64).log2();
    let strength = evaluate_strength(&value);

    Ok(GeneratedSecret {
        value,
        entropy_bits,
        strength,
    })
}

fn capitalize_word(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::with_capacity(word.len());
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

/// Generates a memorable random passphrase from the embedded offline wordlist.
pub fn generate_passphrase(options: &PassphraseOptions) -> AppResult<GeneratedSecret> {
    if !(MIN_PASSPHRASE_WORDS..=MAX_PASSPHRASE_WORDS).contains(&options.words) {
        return Err(AppError::InvalidInput {
            message: format!(
                "Passphrase word count must be between {MIN_PASSPHRASE_WORDS} and {MAX_PASSPHRASE_WORDS}"
            ),
        });
    }

    let mut rng = OsRng;
    let mut parts: Vec<String> =
        Vec::with_capacity(options.words + usize::from(options.include_number));

    for _ in 0..options.words {
        let idx = rng.gen_range(0..WORDLIST.len());
        let word = WORDLIST[idx];
        if options.capitalize {
            parts.push(capitalize_word(word));
        } else {
            parts.push(word.to_string());
        }
    }

    if options.include_number {
        let num: u8 = rng.gen_range(10..=99);
        parts.push(num.to_string());
    }

    let value = parts.join(&options.separator);
    let mut entropy_bits = (options.words as f64) * (WORDLIST.len() as f64).log2();
    if options.include_number {
        entropy_bits += 90.0_f64.log2();
    }
    let strength = evaluate_strength(&value);

    Ok(GeneratedSecret {
        value,
        entropy_bits,
        strength,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn all_charsets(length: usize, exclude_ambiguous: bool) -> PasswordOptions {
        PasswordOptions {
            length,
            uppercase: true,
            lowercase: true,
            numbers: true,
            symbols: true,
            exclude_ambiguous,
        }
    }

    #[test]
    fn wordlist_has_at_least_512_distinct_clean_ascii_words() {
        assert!(
            WORDLIST.len() >= 512,
            "expected >= 512 words, got {}",
            WORDLIST.len()
        );
        let mut seen = HashSet::new();
        for &word in WORDLIST {
            assert!(!word.is_empty(), "wordlist contains empty word");
            assert!(
                word.chars().all(|c| c.is_ascii_lowercase()),
                "word '{word}' is not clean ASCII lowercase"
            );
            assert!(seen.insert(word), "duplicate word in wordlist: '{word}'");
        }
    }

    #[test]
    fn generate_password_validates_length_bounds() {
        assert!(generate_password(&all_charsets(7, false)).is_err());
        assert!(generate_password(&all_charsets(129, false)).is_err());
        assert!(generate_password(&all_charsets(8, false)).is_ok());
        assert!(generate_password(&all_charsets(128, false)).is_ok());
    }

    #[test]
    fn generate_password_requires_at_least_one_charset() {
        let opts = PasswordOptions {
            length: 16,
            uppercase: false,
            lowercase: false,
            numbers: false,
            symbols: false,
            exclude_ambiguous: false,
        };
        assert!(generate_password(&opts).is_err());
    }

    #[test]
    fn generate_password_respects_single_charsets_and_exclude_ambiguous() {
        let digits_only = PasswordOptions {
            length: 64,
            uppercase: false,
            lowercase: false,
            numbers: true,
            symbols: false,
            exclude_ambiguous: true,
        };
        let secret = generate_password(&digits_only).expect("digits only");
        assert_eq!(secret.value.len(), 64);
        assert!(secret.value.chars().all(|c| c.is_ascii_digit()));
        assert!(!secret.value.contains('0'));
        assert!(!secret.value.contains('1'));
        let expected_entropy = 64.0 * 8.0_f64.log2();
        assert!((secret.entropy_bits - expected_entropy).abs() < 1e-9);

        let all_no_ambig = all_charsets(128, true);
        let secret2 = generate_password(&all_no_ambig).expect("all charsets no ambig");
        for ambig in AMBIGUOUS_CHARS {
            assert!(
                !secret2.value.contains(ambig),
                "ambiguous char '{ambig}' appeared"
            );
        }
    }

    #[test]
    fn generate_password_guarantees_each_enabled_charset() {
        for _ in 0..50 {
            let secret = generate_password(&all_charsets(8, false)).expect("gen 8");
            assert_eq!(secret.value.len(), 8);
            assert!(secret.value.chars().any(|c| UPPERCASE.contains(c)));
            assert!(secret.value.chars().any(|c| LOWERCASE.contains(c)));
            assert!(secret.value.chars().any(|c| NUMBERS.contains(c)));
            assert!(secret.value.chars().any(|c| SYMBOLS.contains(c)));
            assert!(secret.strength.score <= 4);
        }
    }

    #[test]
    fn generate_passphrase_validates_word_bounds() {
        let make = |words| PassphraseOptions {
            words,
            separator: "-".to_string(),
            capitalize: false,
            include_number: false,
        };
        assert!(generate_passphrase(&make(2)).is_err());
        assert!(generate_passphrase(&make(13)).is_err());
        assert!(generate_passphrase(&make(3)).is_ok());
        assert!(generate_passphrase(&make(12)).is_ok());
    }

    #[test]
    fn generate_passphrase_applies_capitalize_separator_and_number() {
        let opts = PassphraseOptions {
            words: 5,
            separator: "_".to_string(),
            capitalize: true,
            include_number: true,
        };
        let secret = generate_passphrase(&opts).expect("passphrase");
        let parts: Vec<&str> = secret.value.split('_').collect();
        assert_eq!(parts.len(), 6);
        for word in &parts[..5] {
            let first = word.chars().next().expect("non-empty word");
            assert!(
                first.is_ascii_uppercase(),
                "expected capitalized word: {word}"
            );
        }
        let num: u32 = parts[5].parse().expect("2-digit suffix");
        assert!((10..=99).contains(&num));

        let expected_entropy = 5.0 * (WORDLIST.len() as f64).log2() + 90.0_f64.log2();
        assert!((secret.entropy_bits - expected_entropy).abs() < 1e-9);
    }

    #[test]
    fn evaluate_strength_handles_empty_gracefully() {
        let strength = evaluate_strength("");
        assert_eq!(strength.score, 0);
        assert!(strength.warning.is_some());
        assert!(!strength.crack_time_display.is_empty());
    }
}
