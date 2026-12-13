/*
  The banner of the tool as text: its artwork, its name in large letters, and the caption.

  These are the texts of leonis/src/banner.py, which the command line
  prints in a terminal. The dashboard is built without the Python files, so
  it has a copy. Tests compare the copy with the original, so nothing can
  change in one place and stay as it was in the other. To replace a picture,
  paste the new one into both files.

  The backslash behind an opening quote keeps the first line break out of
  the text, so that the first line of a picture can start on a line of its
  own.
*/

/** The artwork: a picture made of braille characters. */
export const ARTWORK = `\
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
`;

/**
 * One line of an emblem: the line of the picture, its first and last column there (all counted
 * from 0), and how many of the line's four rows of dots belong to the emblem, counted from the
 * top. 4 is the whole line.
 */
export type EmblemLine = [line: number, first: number, last: number, rows: number];

/**
 * The lion emblem on the jacket, the part of the artwork that has a colour of its own.
 *
 * A line of the picture may have several entries. The lion is two lines, the first character
 * under them (line 24, column 55), and one single dot of the character behind that one: its top
 * left dot, which is all there is in its first row of dots. The rest of that character and the
 * two behind it are a line of the jacket.
 */
export const EMBLEM: EmblemLine[] = [
  [22, 54, 58, 4],
  [23, 53, 58, 4],
  [24, 55, 55, 4],
  [24, 56, 56, 1],
];

/** The name of the tool in large letters, six lines high. */
export const NAME_IN_LARGE_LETTERS = `\
██╗     ███████╗ ██████╗ ███╗   ██╗██╗███████╗
██║     ██╔════╝██╔═══██╗████╗  ██║██║██╔════╝
██║     █████╗  ██║   ██║██╔██╗ ██║██║███████╗
██║     ██╔══╝  ██║   ██║██║╚██╗██║██║╚════██║
███████╗███████╗╚██████╔╝██║ ╚████║██║███████║
╚══════╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝╚══════╝
`;

/** The line under the large letters: what kind of tool this is. */
export const CAPTION = 'SOC log analyzer';
