/// Names found in page titles besides the ones every decoder knows. HTML names are case-sensitive
/// (`&Eacute;` is not `&eacute;`), so this table is not for text that was lowercased first.
const TEXT_ENTITIES: [(&str, char); 108] = [
    ("Agrave;", 'À'), ("Aacute;", 'Á'), ("Acirc;", 'Â'), ("Atilde;", 'Ã'), ("Auml;", 'Ä'),
    ("Aring;", 'Å'), ("AElig;", 'Æ'), ("Ccedil;", 'Ç'), ("Egrave;", 'È'), ("Eacute;", 'É'),
    ("Ecirc;", 'Ê'), ("Euml;", 'Ë'), ("Igrave;", 'Ì'), ("Iacute;", 'Í'), ("Icirc;", 'Î'),
    ("Iuml;", 'Ï'), ("ETH;", 'Ð'), ("Ntilde;", 'Ñ'), ("Ograve;", 'Ò'), ("Oacute;", 'Ó'),
    ("Ocirc;", 'Ô'), ("Otilde;", 'Õ'), ("Ouml;", 'Ö'), ("times;", '×'), ("Oslash;", 'Ø'),
    ("Ugrave;", 'Ù'), ("Uacute;", 'Ú'), ("Ucirc;", 'Û'), ("Uuml;", 'Ü'), ("Yacute;", 'Ý'),
    ("THORN;", 'Þ'), ("szlig;", 'ß'), ("agrave;", 'à'), ("aacute;", 'á'), ("acirc;", 'â'),
    ("atilde;", 'ã'), ("auml;", 'ä'), ("aring;", 'å'), ("aelig;", 'æ'), ("ccedil;", 'ç'),
    ("egrave;", 'è'), ("eacute;", 'é'), ("ecirc;", 'ê'), ("euml;", 'ë'), ("igrave;", 'ì'),
    ("iacute;", 'í'), ("icirc;", 'î'), ("iuml;", 'ï'), ("eth;", 'ð'), ("ntilde;", 'ñ'),
    ("ograve;", 'ò'), ("oacute;", 'ó'), ("ocirc;", 'ô'), ("otilde;", 'õ'), ("ouml;", 'ö'),
    ("divide;", '÷'), ("oslash;", 'ø'), ("ugrave;", 'ù'), ("uacute;", 'ú'), ("ucirc;", 'û'),
    ("uuml;", 'ü'), ("yacute;", 'ý'), ("thorn;", 'þ'), ("yuml;", 'ÿ'), ("OElig;", 'Œ'),
    ("oelig;", 'œ'), ("Scaron;", 'Š'), ("scaron;", 'š'), ("Yuml;", 'Ÿ'), ("lt;", '<'), ("gt;", '>'),
    ("laquo;", '«'), ("raquo;", '»'), ("lsaquo;", '‹'), ("rsaquo;", '›'), ("ldquo;", '“'),
    ("rdquo;", '”'), ("sbquo;", '‚'), ("bdquo;", '„'), ("iexcl;", '¡'), ("iquest;", '¿'),
    ("cent;", '¢'), ("pound;", '£'), ("yen;", '¥'), ("euro;", '€'), ("sect;", '§'), ("copy;", '©'),
    ("reg;", '®'), ("trade;", '™'), ("deg;", '°'), ("plusmn;", '±'), ("sup2;", '²'), ("sup3;", '³'),
    ("micro;", 'µ'), ("para;", '¶'), ("middot;", '·'), ("ordf;", 'ª'), ("ordm;", 'º'),
    ("frac14;", '¼'), ("frac12;", '½'), ("frac34;", '¾'), ("bull;", '•'), ("dagger;", '†'),
    ("Dagger;", '‡'), ("larr;", '←'), ("rarr;", '→'), ("vert;", '|'), ("verbar;", '|'),
];

/// Decodes the name at the start of `after_amp`, the text that follows a `&`. Returns the
/// character and the length of the name with its `;`.
pub(super) fn decode_text_entity(after_amp: &str) -> Option<(char, usize)> {
    TEXT_ENTITIES
        .iter()
        .find(|(name, _)| after_amp.starts_with(name))
        .map(|&(name, ch)| (ch, name.len()))
}
