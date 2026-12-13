import pygame
import pygame.locals
import time

doubleclickdelay = 1

# position math because i use these so many times (/s?)

def addpos(p1, p2):
	return (p1[0] + p2[0], p1[1] + p2[1])

def subpos(p1, p2):
	return (p1[0] - p2[0], p1[1] - p2[1])

# element currently receiving keyboard events
kbfocus = None

# set keyboard capture
def capturekb(g):
	global kbfocus
	kbfocus = g

# check keyboard capture
def kbcaptured(g):
	return kbfocus is g

# base gui class
class GuiObject:
	# draw this object to `surface` at offset `pos`
	# should not change any state
	def draw(self, surface, pos):
		pass

	# per frame update
	def update(self):
		pass

	# keyboard handlers just get the raw key events (lazy)
	def keydown(self, event):
		pass

	def keyup(self, event):
		pass

	# would this object capture a mouse click at `pos`?
	# should not change any state
	# returns None to indicate it would not,
	# or anything else to indicate that it would
	# pos is relative to this object, not global coordinates
	def mousecapture(self, button, pos):
		return None

	# this function is passed the capture object returned from this.mousecapture()
	def mousedown(self, capture, button, pos):
		pass

	# only gets a position delta
	def mousemove(self, dpos):
		pass

	def mouseup(self, button):
		pass

	# similar to mousecapture(), would this object capture a scroll at `pos`
	# other notes are the same
	def scrollcapture(self, pos):
		return None

	# dpos is the scroll amount
	def scroll(self, capture, dpos):
		pass

# just a group of elements
# for organization mostly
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

	# there are no keyboard handlers because individual elements should handle it themselves

	def mousecapture(self, button, pos):
		# reverse order because usually you want the top object to capture mouse events first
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

# a GuiGroup with a clipping rectangle
# implemented by creating a new surface, though could possibly use pygame clip rectangle
class GuiContainer(GuiGroup):
	def __init__(self, size, objs):
		GuiGroup.__init__(self, objs)
		self.size = size

	def mousecapture(self, button, pos):
		if not pygame.Rect((0, 0), self.size).collidepoint(pos):
			return None
		return GuiGroup.mousecapture(self, button, pos)

	def draw(self, surface, pos):
		temp = pygame.Surface(self.size, flags = pygame.SRCALPHA)
		temp.fill((0, 0, 0, 0))
		for opos,obj in self.objs:
			obj.draw(temp, opos)
		surface.blit(temp, pos)

# just a colored rectangle
class GuiRect(GuiObject):
	def __init__(self, color, size):
		self.size = size
		self.color = color

	def draw(self, surface, pos):
		pygame.draw.rect(surface, self.color, (pos, self.size))

# a button that changes color when the mouse is pressed on it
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

# a horizontal slider
class GuiHSlider(GuiObject):
	def __init__(self, slidelength, slidewidth, sliderwidth, sliderheight, color1, color2):
		self.slidelength = slidelength # how far the slide can move (not the actual size of the slider gui)
		self.slidewidth = slidewidth # width (vertical) of the slide channel
		self.sliderwidth = sliderwidth
		self.sliderheight = sliderheight
		self.color1 = color1 # slide channel color
		self.color2 = color2 # slider color
		self.sliderpos = 0 # position in pixels
		self.pressed = False
		self.sliderposunclamped = 0 # to allow the slider to stay aligned when the mouse is dragged past the end and back
		self.lastclicktime = 0 # double click timer

	def draw(self, surface, pos):
		# draw the slide channel
		# the width is extended by the width of the slider so the ends line up with the slider at its endpoints
		pygame.draw.rect(surface, self.color1, (
			(pos[0], pos[1] + self.sliderheight / 2 - self.slidewidth / 2),
			(self.slidelength + self.sliderwidth, self.slidewidth)
		))

		# draw the slider
		pygame.draw.rect(surface, self.color2, (
			(pos[0] + self.sliderpos, pos[1]),
			(self.sliderwidth, self.sliderheight)
		))

	def mousecapture(self, button, pos):
		if button == 1:
			if pygame.Rect((self.sliderpos, 0), (self.sliderwidth, self.sliderheight)).collidepoint(pos):
				return 1 # direct hit on the slider
			if pygame.Rect((0, self.sliderheight / 2 - self.slidewidth / 2), (self.slidelength + self.sliderwidth, self.slidewidth)).collidepoint(pos):
				return 2 # click inside bounding rectangle
		return None

	# clicks on the slider just grab the slider
	# double clicks outside the slider snap the slider to the mouse position
	def mousedown(self, capture, button, pos):
		if capture == 1: # direct hit on slider
			self.pressed = True
			self.sliderposunclamped = self.sliderpos
		if capture == 2: # click inside bounding rectangle
			now = time.time()
			if now - self.lastclicktime < doubleclickdelay: # if there have been 2 clicks in a short time, snap the slider to the mouse
				self.pressed = True
				self.sliderposunclamped = self.sliderpos = max(0, min(self.slidelength, pos[0] - self.sliderwidth / 2))
			else:
				self.lastclicktime = now # otherwise just set the time of last click

	def mousemove(self, dpos):
		if self.pressed:
			self.sliderposunclamped += dpos[0]
			self.sliderpos = max(0, min(self.slidelength, self.sliderposunclamped)) # clamp the visual slider value

	def mouseup(self, button):
		if button == 1:
			self.pressed = False

	def scrollcapture(self, pos):
		if pygame.Rect((0, 0), (self.slidelength + self.sliderwidth, self.sliderheight)).collidepoint(pos):
			return True
		return None

	# you can scroll horizontally to move the slider too
	# isn't that cool ??
	def scroll(self, capture, dpos):
		if not self.pressed:
			self.sliderposunclamped -= dpos[0]
			self.sliderpos = max(0, min(self.slidelength, self.sliderposunclamped))

# text entry
class GuiEntry(GuiObject):
	def __init__(self, size, font, color, bordercolor):
		self.size = size
		self.font = font
		self.color = color # text color
		self.bordercolor = bordercolor
		self.text = ''

	def draw(self, surface, pos):
		pygame.draw.rect(surface, self.bordercolor, (
			(pos[0], pos[1]),
			self.size
		), width = 1)
		text = self.font.render(self.text, True, self.color)
		surface.blit(text, (pos[0], pos[1]))
		if kbcaptured(self): # draw a cursor line heart emoji # it doesn't blink yet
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
		# gotta handle all the special keys that have text representations for some reason
		if event.key == pygame.locals.K_BACKSPACE:
			self.text = self.text[:-1]
		elif event.key == pygame.locals.K_ESCAPE or event.key == pygame.locals.K_RETURN:
			capturekb(None)
		elif event.key == pygame.locals.K_TAB:
			pass
		else:
			self.text += event.unicode

# toggle switch
# click -> on
# click again -> off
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

def main():
	import sys

	pygame.font.init()

	# you can put an element twice and it's interactable in both places !!
	slider = GuiHSlider(200, 6, 15, 30, (100, 100, 100), (200, 200, 200))

	# test everything except GuiContainer
	top = GuiGroup([
		((100, 100), GuiRect((0, 255, 0), (100, 100))),
		((100, 200), GuiRect((255, 0, 0), (100, 100))),
		((200, 200), GuiButton((255, 0, 0), (255, 255, 0), (100, 100))),
		((200, 100), slider),
		((200, 150), GuiEntry((100, 20), pygame.font.SysFont(None, 20), (0, 0, 0), (200, 200, 200))),
		((100, 300), slider),
		((300, 200), GuiToggle((200, 200, 200), (200, 200, 200), (100, 100, 100), (45, 25), (15, 15))),
	])

	pygame.init()

	display = pygame.display.set_mode((640, 480), pygame.RESIZABLE)
	clock = pygame.time.Clock()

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
			# !!! key up events are not handled yet !!!

		top.update()

		display.fill((255, 255, 255))
		top.draw(display, (0, 0))

		pygame.display.flip()
		clock.tick(60)

if __name__ == '__main__':
	main()

# i think a next step would be to add callbacks and associated functions
# so i can link the scroll of a container to a slider

# also some kind of layout algorithm so i don't have to manually place everything
# i'm thinking tkinter pack would be easiest