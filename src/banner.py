"""
The banner: the artwork of the tool and its name in large letters, for a person at a terminal.

main.py prints it in front of the report, and only when a person is looking:
the output goes to a terminal, --json is not given and --no-banner is not
given. A report that is saved into a file or read by another program (a
pipe) holds the report and nothing else.

Both pictures are fixed text in this file. Nothing draws them when the tool
runs, and no program such as figlet is needed.
- The artwork is made of braille characters (U+2800 to U+28FF). Each one is
  a cell of two by four dots, so a terminal shows a picture made of dots.
- The name is made of block and box-drawing characters, in the style that
  the banner program figlet calls "ANSI Shadow".

The artwork is shown in blue and the lion emblem on the jacket in yellow,
where the terminal takes colours (see coloured_artwork, and colours_wanted
in main.py). The name keeps the terminal's own text colour.

Neither picture is ASCII, and a terminal has a width. So two more things
decide what is shown:
- a picture that does not fit into the width of the terminal is left out,
  because a line that wraps turns it into noise (see banner_for);
- an output whose encoding cannot hold the characters of both pictures
  (Python told to write ASCII, an old Windows code page) gets no banner at
  all, at any width (see can_be_written, and show_banner in main.py).
"""

from __future__ import annotations

# The name of the tool, as documentation and the help page write it.
NAME = "Leonis"

# The line under the large letters: what kind of tool this is.
CAPTION = "SOC log analyzer"

# The artwork. The spaces inside it are ordinary spaces and no line ends with
# one. To replace it, paste the new picture between the two lines of quotes,
# and find the cells of EMBLEM again (below). Two more places show the same
# picture and are compared with this one by tests: the README, and the
# dashboard's copy in dashboard/src/app/components/banner/banner-text.ts.
ARTWORK = """\
                              ⣀⣤⡶⢒⣒⡻⠟⠉⠉⠉⠶⣮⣳⣄⣀⣀
                            ⣠⡾⠛⢡⣶⠏⣛⠼⢛⠫⠷⠾⣖⢬⣟⣿⠟⠛⠻⣶⡀
                          ⣠⡾⣫⠄⣰⠏⣠⡞⢁⡤⠊⢁⣤⣀⡤⢼⣿⣯⠭⢉⣀ ⠛⣦⡀
                         ⢴⣿⠿⢁⡾⣻⣶⠏  ⢠⣾⠶⣶⣭⣿⣾⡋⠅⠠⣄⡈⠓⢄⢜⣷⢄
                        ⡾⣿⠃⡰⣫⠞⡿⣋⠆⠠ ⡟⣥⡾⣶⣺⣯⣻⣧⡷⣵⢆⠁  ⠢⠻⣯⣆
                       ⡜⢱⠃⡬⣶⡏⡊⠴⠃⣠⢠⡆⣏⡩⠃⠉⠉   ⠈⠫⣾⠸⣆ ⡀⠐⣿⣿⡀
                      ⠘⢨⡯⢎⣼⡵⡺⢇⠎⡰⣡⣡⡇⣹⠃        ⢻⠃⢻⣦⡀⢁⡚⣷⢇
                      ⣀⣿⣴⢿⣿⠟⡠⣫⣤⣴⡛⡟⢸⠿      ⢀⣀⣠⢬⣧⢹⣼⡿⣦⣉⠺⣧
                     ⠈⡝⣿⡏⡸⢻⣟⡿⢿⣻⣩⣿⣭⣯⣥⣶⡦⡀ ⢰⣹⣿⣟⣿⣿⣻⡝⣿⣿⣯⡏⣦⣿⡀
                      ⠋⣿⣧⢱⣿⢹⣿⣿⣥⣿⠲⠿⠛⠋⠙⠉⢳ ⠉⠁⠁⠈⠉⠉ ⢱⣸⡷⣿⠇⣷⣿⡷
                       ⢰⢿⣯⣿⣜⣟⣞⢾⣡               ⣸⣿⣧⢋⣾⣿⣋⠇
                       ⠘⣾⠿⡼⣯⣿⣻⣿⣏      ⣀ ⢀⡀     ⢰⢉⣿⣾⣿⣿⠃
                        ⠘⢦⢹⣯⡻⡿⣶⣬⠎⠄    ⠙⠛⠋⠁ ⣀   ⡌⣸⡿⣿⠏⠈
                           ⠁⢳⣼⣿⣿⢸⢄  ⠈⠈⠉⣉⣉⡉⠉  ⢀⣼⣷⣿⣿⣿⣦⡀
                           ⠰⢿⣷⣾⣿⡁⠁⠻⣦⡀      ⢀⣴⡿⠈⡧⢿⣿⣿ ⠁
                            ⠙⠹⣿⣿⡿⡧⡀⠉⠙⢕⠢⠤⠤⠤⢐⠝⠁ ⣠⢿⣟⠟
                             ⡠⣾⠁⡏⠷⢤⣈⡓⠠⡙⣄⣀⠔⠁⢠⠐⣈⡥⢚⡏⢳⣄
                         ⢀⣠⣴⡿⣿⠃ ⣧⢢⠰⣄⠙⡂⣿⠶⣄⠠⣴⡇⣸⣁⠖⢎⣇ ⢻⣷⣦⡀
                   ⣀⣀⣤⣴⠶⣻⡿⠿⠋⠐⠃  ⢹⣮⡱⣞⠟⢷⣼⠷⣮⢤⣖⣮⡙⠳⡮⣽⡏  ⠁⠉⠻⣷⡶⣤⣀⡀
          ⣀⣀⣤⣤⣤⣶⣶⣿⣿⠛⠛⠋⣡⡾⠋    ⢀⣴⠾ ⢻⣉⢲⡿⠋⢐⡟⠁⡼⠂⢿⡩⣰⡟⣀⡇⠰⢦⣄   ⠙⢦⡝⠻⢿⣶⣤⣤⣀⡀
        ⣼⡟⠋⠉⠙⠛⠉⠉⠈⠈⠉  ⠈⠛⠛⠻⠷⣶⡶⣶⠟⠁  ⠈⢿⠏⣣⡴⡟ ⣼⠃ ⠘⢷⠌⠷⣽⠃  ⠙⢷⣤⣶⡶⠶⠟⠂   ⠉⠙⠻⠿⠿⠶⣶⣶⣄⠁
       ⣼⠏            ⣠⣤⡶⠾⠛⠋⠁      ⠈⢷⢩⠕⡇⢸⠇   ⢀⣀⡁⡟     ⠈⠉⠛⢻⠶⣦⣤⣀         ⠹⡆⣀⣠⣤⡶
      ⣸⠇             ⠘⣷⡀           ⠈⢾⣰⣧⡸ ⢀⡤⠚⡟⣉⣾⠁      ⢠⢾⣩⣟⢦⣨⡿          ⢻⣿⣉ ⣴
     ⢠⡟               ⠘⣷⡀            ⠹⡜⡇⡴⢩⠏ ⢳⣿⠇      ⠘⠯⢝⣯⢺⡕⡿⠁          ⠈⣟⠻⢟⣻
     ⣾⣷                ⠸⣧             ⠙⣇⢀⠆⣰⡧⣪⡉⣀ ⠈⢉⣉⠐⠠⢀ ⢛⣵⣟⠁             ⢹⠲⣾⣽
     ⣿⡟⠧                ⠹⣧             ⠈⢻⠔⠉⢀ ⠄⠈⡉⠙⠛⠻⠿⣶⡄⠡⡾⠋              ⢰⠸⡆⠘⠿
     ⣿                   ⢹⣧          ⠐⢀⠔⠁⢀⠔⠁ ⠤ ⡉⠛⠳⠶⣦⢙⣽⠛⠃               ⡎⢘
     ⢹⡄                   ⢻⣆       ⢀⢤⢶⠁     ⢀⡠⡀⠉⠛⠲⢦⣾⣿⠇  ⠐⡦⠴⠾⠭⠚⠓⠚⠒⠒⣊⣉⣹  ⡇⡅
    ⣴⣿⠶⠋⠉⠉⠁                ⢿⡄⣀⣤⣶⡖⢾⡿⢻⡈⡊⠆      ⣠⠴⣿⣳⣢⠞⢡⡟    ⠘⠒⠒⠊⠉⠉⠉⠉⠉    ⢀⠇⡅
    ⢸⡆                  ⢀⣀⣤⣾⡿⠟⠋⠉⡇⠘⣇⢄⢣⣙⢔⢄⡀  ⣠⠔⠁ ⠉⠉⠉ ⣿⠁                 ⢸
  ⣠ ⣸⣠⡞⠁   ⣠⠔        ⢀⣤⣾⣿⠟⠉⠉    ⢸ ⠹⣎⠊⢣⣯⠶⠔⠒⣿⣿⣦     ⢰⡟                 ⡔⠙⡄ ⢀⡀⠂
  ⣶⡤⣿⡟⠁⢀⣠⣴⠋        ⢀⡴⠛⠛⣿         ⢧ ⠹⣿⡟⠁   ⠈⠋⠁     ⢸⡇               ⡠⡚⠁ ⡇  ⠉⠓
  ⣭⣤⡿⢀⡴⠟⠁ ⢀    ⣀⣤⣶⡾⠋   ⣿      ⣠⣄ ⠈⣷⠴⠛     ⠂       ⢸⡇              ⠊    ⢸
  ⣠⢰⡷⢋⣠⠴⢒⣋⢭⡧⢖⡿⠟⠉⢚⠏     ⢻⡇  ⢠⣶⡆⠻⣟⡤⠖        ⣰⣶⣦     ⢸⡇     ⢀⠠⠔⠈⠁         ⠈⡆ ⠂⠛
  ⢿⣞⡴⢋⣡⡶⠋⠐⠋⠐⠋          ⠸⣷  ⢀⣩⠕⠊⠁          ⡙⠛⠋     ⢸⣧  ⢀⠤⠈⠁              ⢱
"""

# The name in large letters, six lines high.
NAME_IN_LARGE_LETTERS = """\
██╗     ███████╗ ██████╗ ███╗   ██╗██╗███████╗
██║     ██╔════╝██╔═══██╗████╗  ██║██║██╔════╝
██║     █████╗  ██║   ██║██╔██╗ ██║██║███████╗
██║     ██╔══╝  ██║   ██║██║╚██╗██║██║╚════██║
███████╗███████╗╚██████╔╝██║ ╚████║██║███████║
╚══════╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝╚══════╝
"""


# The lion emblem on the jacket: the part of the artwork that gets a colour
# of its own. One entry per line of the picture it is on: the line, its first
# column and its last column (all counted from 0), and how many of the four
# rows of dots of that line belong to the emblem, counted from the top. 4 is
# the whole line; a smaller number is for an emblem that ends in the middle
# of a line of characters. A line of the picture may have several entries.
# The lion is two lines of the picture, the first character under them
# (line 24, column 55), and one single dot of the character behind that one:
# its top left dot, which is all there is in its first row of dots. The rest
# of that character and the two behind it are the jacket's: a line that runs
# on towards the hand. The web page shows the single dot in the emblem's
# colour. A terminal cannot: it gives a whole character one colour, and five
# of that character's six dots are the jacket's (see emblem_characters).
# The numbers belong to this artwork; with another picture they have to be
# found again (or the list emptied). The dashboard's copy (banner-text.ts,
# see above) has to say the same.
EMBLEM = [
    (22, 54, 58, 4),
    (23, 53, 58, 4),
    (24, 55, 55, 4),
    (24, 56, 56, 1),
]

# A braille character is the number 0x2800 plus one bit for every raised dot.
# These are the bits of its four rows of dots, from the top row to the bottom
# row; each row has a left and a right dot.
FIRST_BRAILLE = 0x2800
LAST_BRAILLE = 0x28FF
BITS_OF_ROWS = (0x01 | 0x08, 0x02 | 0x10, 0x04 | 0x20, 0x40 | 0x80)

# Colours are switched on and off with escape codes: the character ESC, "[",
# a number and "m". A terminal does not show them; it changes the colour of
# what follows. 94 is bright blue, 93 bright yellow, and 0 goes back to the
# terminal's own colours. NAME_COLOUR is empty: the name is not coloured.
ARTWORK_COLOUR = "\x1b[94m"
EMBLEM_COLOUR = "\x1b[93m"
NAME_COLOUR = ""
NO_COLOUR = "\x1b[0m"


def width_of(picture: str) -> int:
    """Return how many columns a picture needs: the length of its longest line."""
    return max(len(line) for line in picture.splitlines())


def fits(picture: str, columns: int) -> bool:
    """
    Say whether a picture fits into a terminal that is `columns` wide.

    One column has to stay free. Some terminals move to the next line as
    soon as the last column is written, and the line break that follows
    would then leave an empty line under every line of the picture.
    """
    return width_of(picture) < columns


def centred(picture: str, width: int) -> str:
    """
    Return a picture moved to the middle of `width` columns.

    Every line gets the same number of spaces in front, so the picture keeps
    its shape. A picture wider than `width` stays at the left edge.
    """
    margin = " " * max(0, (width - width_of(picture)) // 2)
    return "\n".join(margin + line for line in picture.splitlines())


def coloured(picture: str, colour: str) -> str:
    """
    Return a picture with every line switched to a colour at its start and back at its end.

    Each line is coloured by itself. A terminal that scrolls or redraws a
    single line then never carries a colour over into the next one. An empty
    colour ("") leaves the picture as it is.
    """
    if colour == "":
        return picture
    return "\n".join(colour + line + NO_COLOUR for line in picture.splitlines())


def raised_dots(character: str, rows: int) -> int:
    """Return how many dots of a character are raised in its first `rows` rows of dots. 4 rows are the whole character."""
    code = ord(character)
    if code < FIRST_BRAILLE or code > LAST_BRAILLE:
        return 0
    raised = code - FIRST_BRAILLE
    count = 0
    for bits_of_row in BITS_OF_ROWS[:rows]:
        # bin(...).count("1") counts the bits that are set: the dots of this row that are raised.
        count += bin(raised & bits_of_row).count("1")
    return count


def emblem_characters() -> set[tuple[int, int]]:
    """
    Return the characters of the artwork that a terminal shows in the emblem's colour, each as (line, column).

    A terminal gives a whole character one colour, and a character is two
    dots wide and four high. The emblem can end in the middle of one (see
    EMBLEM). Such a character goes to whichever has more of its dots: it is
    the emblem's when more than half of its raised dots belong to the emblem.
    """
    lines = ARTWORK.splitlines()
    characters = set()
    for line_number, first, last, rows in EMBLEM:
        for column in range(first, last + 1):
            character = lines[line_number][column]
            of_the_emblem = raised_dots(character, rows)
            if of_the_emblem * 2 > raised_dots(character, 4):
                characters.add((line_number, column))
    return characters


def coloured_artwork() -> str:
    """
    Return the artwork in ARTWORK_COLOUR, with the characters of the emblem in EMBLEM_COLOUR.

    Each line starts with the colour of the artwork and ends with the code
    that switches colours off. In between, a colour code is written
    wherever the colour changes from one character to the next.
    """
    of_the_emblem = emblem_characters()
    lines = []
    for line_number, line in enumerate(ARTWORK.splitlines()):
        parts = [ARTWORK_COLOUR]
        current = ARTWORK_COLOUR
        for column, character in enumerate(line):
            colour = ARTWORK_COLOUR
            if (line_number, column) in of_the_emblem:
                colour = EMBLEM_COLOUR
            if colour != current:
                parts.append(colour)
                current = colour
            parts.append(character)
        parts.append(NO_COLOUR)
        lines.append("".join(parts))
    return "\n".join(lines)


def banner_for(columns: int, colours: bool = False) -> str:
    """
    Return the banner for a terminal that is `columns` wide, without a line break at its end.

    One of three things:
    - the artwork fits: the artwork, an empty line, then the name and the
      caption in the middle under it;
    - only the name fits: the name at the left edge and the caption under
      the middle of it;
    - not even the name fits: "" (nothing is shown).

    With colours=True the pictures carry their colour codes. The codes take
    no room on the screen, so what fits is decided on the plain pictures.
    """
    name = NAME_IN_LARGE_LETTERS.rstrip("\n")
    artwork = ARTWORK.rstrip("\n")
    if fits(artwork, columns):
        width = width_of(artwork)
        shown_artwork = artwork
        shown_name = centred(name, width)
        if colours:
            shown_artwork = coloured_artwork()
            shown_name = coloured(shown_name, NAME_COLOUR)
        return "\n".join([shown_artwork, "", shown_name, centred(CAPTION, width)])
    if fits(name, columns):
        shown_name = name
        if colours:
            shown_name = coloured(shown_name, NAME_COLOUR)
        return "\n".join([shown_name, centred(CAPTION, width_of(name))])
    return ""


def can_be_written(text: str, encoding: str | None) -> bool:
    """
    Say whether an output that writes in `encoding` can hold every character of the text.

    main.py tells stdout to write a character it cannot encode as an escape
    ("\\u28ff") instead of failing. That saves a report with one odd name in
    it. For the banner it would mean forty lines of escapes, so the question
    is asked first. An output that names no encoding, or one Python does not
    know, counts as "cannot".
    """
    if not encoding:
        return False
    try:
        text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True
