import guis
import enum

# a GuiGroup with a geometry manager of some sort
# the sub objects should all also be GuiManaged s
class GuiManaged(guis.GuiGroup):
	# the minimum size that this should be arrange() d with
	# going below this size could result in overlapping elements or other undesirable effects i guess
	def min_size(self):
		return (0, 0)

	# move this object's sub objects to fit in a rectangle given by `size`
	def arrange(self, size):
		pass

# tkinter place
# has a defined bounding box
# otherwise is the same as GuiGroup
class GuiManagedPlace(GuiManaged):
	def __init__(self, size, objs):
		super().__init__(objs)
		self.size = size

	def min_size(self):
		return self.size

	def arrange(self, size):
		for _,obj in self.objs:
			obj.arrange(obj.min_size())

class Side(enum.Enum):
	TOP    = N = NORTH = enum.auto()
	LEFT   = W = WEST  = enum.auto()
	BOTTOM = S = SOUTH = enum.auto()
	RIGHT  = E = EAST  = enum.auto()

# tkinter pack
# stretches sub objects to fill the whole side they are packed on
# does not stretch sub objects away from the side they are packed on
class GuiManagedPack(GuiManaged):
	# each element of `objs` is a side and an object
	# `last` will fill the rectangle ending up in the center after all other objects are packed
	def __init__(self, objs, last = None):
		super().__init__([])
		self.managed = objs
		self.last = last

	def min_size(self):
		if self.last is None:
			w,h = 0, 0
		else:
			w,h = self.last.min_size()
		for side,obj in self.managed[::-1]:
			ow,oh = obj.min_size()
			match side:
				case Side.N | Side.S:
					w = max(w, ow)
					h = h + oh
				case Side.E | Side.W:
					w = w + ow
					h = max(h, oh)
		return w, h

	def arrange(self, size):
		# current bounds of the unused area
		x1,y1 = 0, 0
		x2,y2 = size
		self.objs = []
		for side,obj in self.managed:
			ow,oh = obj.min_size()
			match side:
				case Side.N:
					obj.arrange((x2 - x1, oh))
					self.objs.append(((x1, y1), obj))
					y1 += oh
				case Side.S:
					obj.arrange((x2 - x1, oh))
					self.objs.append(((x1, y2 - oh), obj))
					y2 -= oh
				case Side.E:
					obj.arrange((ow, y2 - y1))
					self.objs.append(((x2 - ow, y1), obj))
					x2 -= ow
				case Side.W:
					obj.arrange((ow, y2 - y1))
					self.objs.append(((x1, y1), obj))
					x1 += ow
		self.last.arrange((x2 - x1, y2 - y1))
		self.objs.append(((x1, y1), self.last))

# contains a single unmanaged GuiObject
# puts it centered
# might add anchors eventually
# idk just pack it to a side i guess
class GuiManagedSingle(GuiManaged):
	def __init__(self, size, obj):
		super().__init__([])
		self.size = size
		self.obj = obj

	def min_size(self):
		return self.size

	def arrange(self, size):
		w,h = size
		sw,sh = self.size
		self.objs = [((w / 2 - sw / 2, h / 2 - sh / 2), self.obj)]

class GuiManagedHSlider(GuiManaged):
	def __init__(self, slider):
		super().__init__([])
		self.obj = slider

	def min_size(self):
		return self.obj.sliderwidth, self.obj.sliderheight

	def arrange(self, size):
		w,h = size
		sh = self.obj.sliderheight
		self.obj.slidelength = w - self.obj.sliderwidth
		self.objs = [((0, h / 2 - sh / 2), self.obj)]

class GuiManagedFill(GuiManaged):
	def __init__(self, color):
		super().__init__([])
		self.obj = guis.GuiRect(color, (0, 0))
		self.objs = [((0, 0), self.obj)]

	def min_size(self):
		return (0, 0)

	def arrange(self, size):
		self.obj.size = size

def main():
	import sys
	import pygame

	pygame.font.init()

	rect = guis.GuiRect((50, 50, 50), (100, 100))
	g = GuiManagedPack([
		(Side.N, GuiManagedHSlider(guis.GuiHSlider(200, 6, 15, 30, (100, 100, 100), (200, 200, 200)))),
		], GuiManagedFill((0, 0, 255))
	)
	s1 = guis.GuiHSlider(200, 6, 15, 30, (100, 100, 100), (200, 200, 200))
	s2 = guis.GuiHSlider(200, 6, 15, 30, (100, 100, 100), (200, 200, 200))

	top = guis.GuiGroup([
		((100, 100), s1),
		((100, 135), s2),
		((100, 200), rect),
		((100, 200), g),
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
				if guis.kbfocus is not None:
					guis.kbfocus.keydown(event)
			# !!! key up events are not handled yet !!!

		top.update()

		rect.size = (s1.sliderpos, s2.sliderpos)
		g.arrange((s1.sliderpos, s2.sliderpos))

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