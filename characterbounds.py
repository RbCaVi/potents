import pygame
import sys
import math
import pygame.font
import random
import string
import unicodedata
import vharfbuzz
import os

pygame.init()
pygame.font.init()

# stripped font search code from pygame.sysfont.SysFont
# also added the default case at the end
# this code adapted from L418-L452
# https://github.com/pygame/pygame/blob/85fda3f719d437cf27106afae8c890e6b88ba5f5/src_py/sysfont.py#L390
def searchfont(name):
  fontname = None
  if name:
    if isinstance(name, (str, bytes)):
      name = name.split(b"," if isinstance(name, bytes) else ",")
    for single_name in name:
      if isinstance(single_name, bytes):
        single_name = single_name.decode()

      single_name = pygame.sysfont._simplename(single_name)
      styles = pygame.sysfont.Sysfonts.get(single_name)
      if not styles:
        styles = pygame.sysfont.Sysalias.get(single_name)
      if styles:
        fontname = styles.get((False, False))
        if not fontname:
          fontname = list(styles.items())[0][1]
      if fontname:
        break
  if not fontname:
    fontname = os.path.join(os.path.dirname(pygame.font.__file__), 'freesansbold.ttf')
  return fontname

fontsize = 60
fontname = 'serif'

display = pygame.display.set_mode((800, 600), pygame.RESIZABLE)
clock = pygame.time.Clock()
font = pygame.font.SysFont(fontname, fontsize)
vh = vharfbuzz.Vharfbuzz(searchfont(fontname))

# approximated baseline of text
# calculated as max height of a line + largest negative (downward in font coordinates) y extent (for descender)
baseline = font.size(string.printable)[1] + min(y1 for x1,x2,y1,y2,adv in font.metrics(string.printable))

st = ''

glyphs = vh.shape(st)

yoffset = 0 # offset of the text caused by excessive top diacritics

# measure how much the text is pushed down by excessive top diacritics
def topsize(s):
  s2 = ''.join(c for c in s if unicodedata.combining(c) not in [228, 230, 232, 234]) # just filter them out
  return font.size(s)[1] - font.size(s2)[1]

while True:
  for event in pygame.event.get():
    if event.type == pygame.QUIT:
      sys.exit()
    if event.type == pygame.MOUSEBUTTONDOWN:
      st = 'f9 f x H̵̛͕̞̦̰̜͍̰̥̟͆̏͂̌͑ͅä̷͔̟͓̬̯̟͍̭͉͈̮͙̣̯̬͚̞̭̍̀̾͠  m̴̡̧̛̝̯̹̗̹̤̲̺̟̥̈̏͊̔̑̍͆̌̀̚͝͝b̴̢̢̫̝̠̗̼̬̻̮̺̭͔̘͑̆̎̚ư̵̧̡̥̙̭̿̈̀̒̐̊͒͑r̷̡̡̲̼̖͎̫̮̜͇̬͌͘g̷̹͍͎̬͕͓͕̐̃̈́̓̆̚͝ẻ̵̡̼̬̥̹͇̭͔̯̉͛̈́̕r̸̮̖̻̮̣̗͚͖̝̂͌̾̓̀̿̔̀͋̈́͌̈́̋͜ ' + ''.join(random.sample(string.printable, 10))
      yoffset = topsize(st)
      glyphs = vh.shape(st)

  display.fill((255, 255, 255))

  text = font.render(st, False, (0, 0, 0))
  display.blit(text, (50, 50))

  pygame.draw.rect(display, (255, 0, 0), ((50, 50), font.size(st)), width = 1) # calculated size
  pygame.draw.rect(display, (0, 0, 255), ((50, 50), text.size), width = 1) # actual size

  x = 0
  y = 0
  scale = fontsize / 2048 # conversion from font units to pixels
  if st != '': # harfbuzz shaping an empty string returns None for positions and infos
    # draw a rectangle for each glyph
    for i,(pos,info) in enumerate(zip(glyphs.glyph_positions, glyphs.glyph_infos)):
      xo,yo,dx,dy = pos.position
      ext = vh.hbfont.get_glyph_extents(info.codepoint)

      # how far the rectangle is offset from the current origin
      xb = ext.x_bearing
      yb = ext.y_bearing

      wi = ext.width
      hi = ext.height

      # the pixel coordinates of the rectangles
      gx = (x + xo + xb) * scale
      gy = -(y + yo + yb) * scale
      gw = wi * scale
      gh = -hi * scale

      # rounding to pixels ?? idk if this is necessary
      gx2 = gx + gw
      gy2 = gy + gh
      gx = math.floor(gx)
      gy = math.floor(gy)
      gx2 = math.ceil(gx2)
      gy2 = math.ceil(gy2)
      gw = gx2 - gx
      gh = gy2 - gy

      pygame.draw.rect(display, (0, 255, 0), ((50 + gx, 50 + baseline + yoffset + gy), (gw, gh)), width = 1)

      x += dx
      x = round(x * scale) / scale

  display.blit(text, (50, 50))

  pygame.display.flip()
  clock.tick(60)