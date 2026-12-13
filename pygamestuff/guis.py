def addpos(p1, p2):
	return (p1[0] + p2[0], p1[1] + p2[1])

def subpos(p1, p2):
	return (p1[0] - p2[0], p1[1] - p2[1])

class GuiObject:
	def draw(self, surface, pos):
		pass

	def update(self):
		pass

	def keydown(self, event):
		pass

	def keyup(self, key):
		pass

	def mousecapture(self, button, pos):
		return None

	def mousedown(self, capture, button, pos):
		pass

	def mousemove(self, dpos):
		pass

	def mouseup(self, button):
		pass

	def scrollcapture(self, pos):
		return None

	def scroll(self, capture, dpos):
		pass

class GuiGroup(GuiObject):
	def __init__(self, objs):
		self.objs = objs
		self.pressed = {}

	def draw(self, surface, pos):
		for opos,obj in self.objs:
			obj.draw(surface, addpos(pos, opos))

	def update(self):
		for opos,obj in self.objs:
			obj.update()

	def mousecapture(self, button, pos):
		for i,(opos,obj) in reversed(list(enumerate(self.objs))):
			capture = obj.mousecapture(button, subpos(pos, opos))
			if capture is not None:
				return i, capture
		return None

	def mousedown(self, capture, button, pos):
		i,capture = capture
		self.pressed[button] = i
		opos,obj = self.objs[i]
		obj.mousedown(capture, button, subpos(pos, opos))

	def mousemove(self, dpos):
		for i in set(self.pressed.values()):
			opos,obj = self.objs[i]
			obj.mousemove(dpos)

	def mouseup(self, button):
		if button in self.pressed:
			i = self.pressed[button]
			del self.pressed[button]
			opos,obj = self.objs[i]
			obj.mouseup(button)

	def scrollcapture(self, pos):
		for i,(opos,obj) in reversed(list(enumerate(self.objs))):
			capture = obj.scrollcapture(subpos(pos, opos))
			if capture is not None:
				return i, capture
		return None

	def scroll(self, capture, dpos):
		i,capture = capture
		opos,obj = self.objs[i]
		obj.scroll(capture, dpos)

class GuiContainer(GuiGroup):
	def __init__(self, size, objs):
		GuiGroup.__init__(self, objs)
		self.size = size

	def mousecapture(self, button, pos):
		if not pygame.Rect((0, 0), self.size).collidepoint(pos):
			return None
		return GuiGroup.mousecapture(button, pos)

	def draw(self, surface, pos):
		temp = pygame.Surface(self.size, flags = pygame.SRCALPHA)
		temp.fill((0, 0, 0, 0))
		for opos,obj in self.objs:
			obj.draw(temp, opos)
		surface.blit(temp, pos)

class GuiRect(GuiObject):
	def __init__(self, color, size):
		self.size = size
		self.color = color

	def draw(self, surface, pos):
		pygame.draw.rect(surface, self.color, (pos, self.size))

class GuiButton(GuiObject):
	def __init__(self, color1, color2, size):
		self.size = size
		self.color1 = color1
		self.color2 = color2
		self.pressed = False

	def draw(self, surface, pos):
		pygame.draw.rect(surface, self.color2 if self.pressed else self.color1, (pos, self.size))

	def mousecapture(self, button, pos):
		if button == 1 and pygame.Rect((0, 0), self.size).collidepoint(pos):
			return True
		return None

	def mousedown(self, capture, button, pos):
		self.pressed = True

	def mouseup(self, button):
		if button == 1:
			self.pressed = False

class GuiHSlider(GuiObject):
	def __init__(self, slidelength, slidewidth, sliderwidth, sliderheight, color1, color2):
		# slidelength is 
		# color1 is the background
		# color2 is the slider
		self.slidelength = slidelength # how far the slide can move (not the actual size of the slider gui)
		self.slidewidth = slidewidth # backing of the slide
		self.sliderwidth = sliderwidth
		self.sliderheight = sliderheight
		self.color1 = color1
		self.color2 = color2
		self.sliderpos = 0
		self.pressed = False
		self.sliderposunclamped = 0
		self.click1time = 0

	def draw(self, surface, pos):
		pygame.draw.rect(surface, self.color1, (
			(pos[0], pos[1] + self.sliderheight / 2 - self.slidewidth / 2),
			(self.slidelength + self.sliderwidth, self.slidewidth)
		))
		pygame.draw.rect(surface, self.color2, (
			(pos[0] + self.sliderpos, pos[1]),
			(self.sliderwidth, self.sliderheight)
		))

	def mousecapture(self, button, pos):
		if button == 1:
			if pygame.Rect((self.sliderpos, 0), (self.sliderwidth, self.sliderheight)).collidepoint(pos):
				return 1
			if pygame.Rect((0, self.sliderheight / 2 - self.slidewidth / 2), (self.slidelength + self.sliderwidth, self.slidewidth)).collidepoint(pos):
				return 2
		return None

	def mousedown(self, capture, button, pos):
		if capture == 1:
			self.pressed = True
			self.sliderposunclamped = self.sliderpos
		if capture == 2:
			now = time.time()
			if now - self.click1time < doubleclickdelay:
				self.pressed = True
				self.sliderposunclamped = self.sliderpos = max(0, min(self.slidelength, pos[0] - self.sliderwidth / 2))
			else:
				self.click1time = now

	def mousemove(self, dpos):
		if self.pressed:
			self.sliderposunclamped += dpos[0]
			self.sliderpos = max(0, min(self.slidelength, self.sliderposunclamped))

	def mouseup(self, button):
		if button == 1:
			self.pressed = False

	def scrollcapture(self, pos):
		if pygame.Rect((0, 0), (self.slidelength + self.sliderwidth, self.sliderheight)).collidepoint(pos):
			return True
		return None

	def scroll(self, capture, dpos):
		if not self.pressed:
			self.sliderposunclamped -= dpos[0]
			self.sliderpos = max(0, min(self.slidelength, self.sliderposunclamped))

class GuiEntry(GuiObject):
	def __init__(self, size, font, color, bordercolor):
		self.size = size
		self.font = font
		self.color = color
		self.bordercolor = bordercolor
		self.text = ''

	def draw(self, surface, pos):
		pygame.draw.rect(surface, self.bordercolor, (
			(pos[0], pos[1]),
			self.size
		), width = 1)
		text = self.font.render(self.text, True, self.color)
		surface.blit(text, (pos[0], pos[1]))
		if kbcaptured(self):
			pygame.draw.line(surface, self.bordercolor, 
				(pos[0] + text.width, pos[1]),
				(pos[0] + text.width, pos[1] + self.size[1]),
				width = 1
			)

	def mousecapture(self, button, pos):
		if button == 1:
			if pygame.Rect((0, 0), self.size).collidepoint(pos):
				return 1
		return None

	def mousedown(self, capture, button, pos):
		if capture == 1:
			capturekb(self)

	def keydown(self, event):
		if event.key == pygame.locals.K_BACKSPACE:
			self.text = self.text[:-1]
		elif event.key == pygame.locals.K_ESCAPE or event.key == pygame.locals.K_RETURN:
			capturekb(None)
		elif event.key == pygame.locals.K_TAB:
			pass
		else:
			self.text += event.unicode

class GuiToggle(GuiObject):
	def __init__(self, offcolor, oncolor, slidecolor, size, slidesize):
		self.size = size
		self.slidesize = slidesize
		self.offcolor = offcolor
		self.oncolor = oncolor
		self.slidecolor = slidecolor
		self.state = False
		self.padding = (self.size[1] - self.slidesize[1]) / 2

	def draw(self, surface, pos):
		pygame.draw.rect(surface, self.oncolor if self.state else self.offcolor, (pos, self.size))
		pygame.draw.rect(surface, self.slidecolor, ((pos[0] + self.size[0] - self.padding - self.slidesize[0] if self.state else pos[0] + self.padding, pos[1] + self.padding), self.slidesize))

	def mousecapture(self, button, pos):
		if button == 1 and pygame.Rect((0, 0), self.size).collidepoint(pos):
			return True
		return None

	def mousedown(self, capture, button, pos):
		self.state = not self.state

import pygame
import pygame.locals
import sys
import math
import time

pygame.font.init()

slider = GuiHSlider(200, 6, 15, 30, (100, 100, 100), (200, 200, 200))

top = GuiGroup([
	((100, 100), GuiRect((0, 255, 0), (100, 100))),
	((100, 200), GuiRect((255, 0, 0), (100, 100))),
	((200, 200), GuiButton((255, 0, 0), (255, 255, 0), (100, 100))),
	((200, 100), slider),
	((200, 150), GuiEntry((100, 20), pygame.font.SysFont(None, 20), (0, 0, 0), (200, 200, 200))),
	((100, 300), slider),
	((300, 200), GuiToggle((200, 200, 200), (200, 200, 200), (100, 100, 100), (45, 25), (15, 15))),
])

doubleclickdelay = 1

pygame.init()

display = pygame.display.set_mode((640, 480), pygame.RESIZABLE)
clock = pygame.time.Clock()

kbfocus = None

def capturekb(g):
	global kbfocus
	kbfocus = g

def kbcaptured(g):
	return kbfocus is g

while True:
	for event in pygame.event.get():
		if event.type == pygame.QUIT:
			sys.exit()
		if event.type == pygame.MOUSEBUTTONDOWN:
			capture = top.mousecapture(event.button, event.pos)
			if capture is not None:
				top.mousedown(capture, event.button, event.pos)
		if event.type == pygame.MOUSEMOTION:
			top.mousemove(event.rel)
		if event.type == pygame.MOUSEBUTTONUP:
			top.mouseup(event.button)
		if event.type == pygame.MOUSEWHEEL:
			capture = top.scrollcapture(event.pos)
			if capture is not None:
				top.scroll(capture, (event.precise_x, event.precise_y))
		if event.type == pygame.KEYDOWN:
			print(event, pygame.key.name(event.key))
			if kbfocus is not None:
				kbfocus.keydown(event)

	top.update()
	display.fill((255, 255, 255))
	top.draw(display, (0, 0))
	pygame.display.flip()
	clock.tick(60)