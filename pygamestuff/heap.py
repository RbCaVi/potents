import pygame
import sys
import itertools

# display a visualization of heap push/heapify up and heap pop/heapify down for both max and min heaps
# click to advance to the next example when the animation finishes
# requires pygame

pygame.font.init()
font = pygame.font.SysFont('', 25)

# the animations work using a generator which updates the state by one frame each iteration
# this generator is called once per frame
# objects are drawn to the screen using their .draw() method after adding them to the `drawables` list

BLACK = (0, 0, 0)
WHITE = (255, 255, 255)
RED = (255, 0, 0)
GREEN = (0, 255, 0)

class Node:
	def __init__(self, x, y, val):
		# position of box
		self.x = x
		self.y = y

		# position of value
		self.dx = x
		self.dy = y

		# value
		self.val = val

		# color of the box outline
		self.outline = BLACK

		# color of the line going to this node's parent
		self.linecolor = BLACK

	# first layer - box
	def draw1(self, surface):
		x,y = self.pos()
		pygame.draw.rect(surface, WHITE, (x - 15, y - 15, 30, 30))
		pygame.draw.rect(surface, self.outline, (x - 15, y - 15, 30, 30), width = 1)

	# second layer - value
	def draw2(self, surface):
		x,y = self.dpos()
		s = font.render(str(self.val), True, BLACK)
		surface.blit(s, (x - s.height / 2, y - s.width / 2))

	# this is only used during Heap.pop
	# usually Heap manages drawing its Nodes in its .draw() method
	def draw(self, surface):
		#self.draw1(surface)
		self.draw2(surface)

	# position of box
	def pos(self):
		return self.x * 40 + 320, self.y * 40 + 50

	# position of value
	def dpos(self):
		return self.dx * 40 + 320, self.dy * 40 + 50

class Heap:
	def __init__(self, items, depth, maxheap = True):
		self.depth = depth # maximum depth of the nodes - used to calculate layout
		self.maxheap = maxheap # is this a max heap? False means this is a min heap
		self.nodes = []
		for v in items:
			[*self.push(v)] # called this way because .push() is an "animation" (generator)

	# return the index of the parent of a node
	@staticmethod
	def parent(i):
		return (i - 1) // 2

	# return the index of the left child of a node
	@staticmethod
	def leftchild(i):
		return 2 * i + 1

	# return the index of the right child of a node
	@staticmethod
	def rightchild(i):
		return 2 * i + 2

	# add this to the drawables list
	def add(self):
		drawables.append(self)
		yield from ()

	# remove this from the drawable list
	def remove(self):
		drawables.remove(self)
		yield from ()

	# draw this heap's edges and nodes
	def draw(self, surface):
		if len(self.nodes) == 0:
			return

		# draw the edges first, so they are under the nodes
		for i,n in enumerate(self.nodes[1:]):
			i = i + 1
			pi = Heap.parent(i)
			p = self.nodes[Heap.parent(i)]
			pygame.draw.line(surface, n.linecolor, n.pos(), p.pos(), width = 3)

		# draw the two layers of the nodes
		for n in self.nodes:
			n.draw1(surface)
		for n in self.nodes:
			n.draw2(surface)

	# play an animation of swapping two elements by their indexes
	def swap(self, i1, i2, duration = 30):
		n1 = self.nodes[i1]
		n2 = self.nodes[i2]
		n1p = n1.x, n1.y
		n2p = n2.x, n2.y

		elapsed = 0
		while elapsed < duration:
			elapsed += 1
			progress = elapsed / duration
			n1.dx,n1.dy = interp(progress, n1p, n2p)
			n2.dx,n2.dy = interp(progress, n2p, n1p)
			yield

		self.nodes[i1] = n2
		self.nodes[i2] = n1
		n1.x,n1.y = n2p
		n2.x,n2.y = n1p

	# flash the line to the parent of certain nodes between black and `highlightcolor`
	# `highlightcolor` for `frames` frames, black for `frames` frames
	# flashes `repeat` times
	def flash(self, highlights, highlightcolor, frames, repeat):
		colors = ([highlightcolor] * frames + [BLACK] * frames) * repeat
		for color in colors:
			for highlight in highlights:
				self.nodes[highlight].linecolor = color
			yield

	# place a new node into the tree structure
	def push(self, value):
		# first node in the heap
		if len(self.nodes) == 0:
			self.nodes.append(Node(0, 0, value))
			return

		# place the node below and to the left or right
		i = len(self.nodes)
		right = (i - 1) & 1
		p = self.nodes[Heap.parent(i)]
		w = 2 ** (self.depth - p.y) / 4
		self.nodes.append(Node(p.x + (w / 2 if right else -w / 2), p.y + 1, value))
		yield from ()

	# push a node and play an animation for heapify up
	def pushheapify(self, value):
		i = len(self.nodes)
		yield from self.push(value)
		yield from self.heapifyup(i)
		if i == 0: # have a bit of delay after the first node is placed in, like all others
			yield from self.flash([i], BLACK, 5, 4)

	# play an animation for heapify up
	def heapifyup(self, i):
		if i != 0: # root cannot heapify up - when you get to root, heapify up is done
			n = self.nodes[i]
			p = self.nodes[Heap.parent(i)]
			if self.unordered(n.val, p.val):
				# if the values need to be swapped to maintain the heap property, swap them,
				# then do a recursive call to heapify up on the parent node
				yield from self.flash([i], RED, 5, 4)
				yield from wait(10)
				yield from self.swap(i, Heap.parent(i))
				yield from self.heapifyup(Heap.parent(i))
				return
			else:
				# no swap needed
				yield from self.flash([i], GREEN, 5, 4)
				return

	# play an animation for removing the root node and moving the last node up to the root
	def pop(self, duration = 30):
		n1 = self.nodes[0]
		n2 = self.nodes[-1]
		n1p = n1.x, n1.y
		n2p = n2.x, n2.y
		n2.x,n2.y = n1p

		elapsed = 0
		while elapsed < duration:
			elapsed += 1
			progress = elapsed / duration
			n1.dx,n1.dy = interp(progress, n1p, (n1p[0] + 1, n1p[1]))
			n2.dx,n2.dy = interp(progress, n2p, n1p)
			yield

		n = self.nodes[0] # save the former root node
		self.nodes[0] = self.nodes.pop() # move the last node to the root
		drawables.append(n) # draw the popped node for a bit
		yield from wait(20)
		drawables.remove(n)

	# play an animation for heapify down
	def heapifydown(self, i):
		n = self.nodes[i]
		cli = self.leftchild(i)
		cri = self.rightchild(i)

		if cli >= len(self.nodes): # this node has no children - heapify down is done
			return

		cl = self.nodes[cli]
		if cri >= len(self.nodes): # this node has a left child but no right child
			if self.unordered(cl.val, n.val):
				# if the values need to be swapped to maintain the heap property, swap them,
				# then do a recursive call to heapify down on the left child
				yield from self.flash([cli], RED, 5, 4)
				yield from wait(10)
				yield from self.swap(cli, i)

				yield from self.heapifydown(cli)
				return
			else:
				yield from self.flash([cli], GREEN, 5, 4)
				return

		cr = self.nodes[cri]
		if self.unordered(cl.val, n.val) and self.unordered(cl.val, cr.val):
			# the left child is the greatest or least
			# swap it, then do a recursive call to heapify down on the left child
			yield from self.flash([cli], RED, 5, 4)
			yield from wait(10)
			yield from self.swap(cli, i)

			yield from self.heapifydown(cli)
		elif self.unordered(cr.val, n.val) and self.unordered(cr.val, cl.val):
			# the right child is the greatest or least
			# swap it, then do a recursive call to heapify down on the right child
			yield from self.flash([cri], RED, 5, 4)
			yield from wait(10)
			yield from self.swap(cri, i)

			yield from self.heapifydown(cri)
		else:
			# no swap needed
			yield from self.flash([cli, cri], GREEN, 5, 4)

	# play the animations of pop and heapify
	def popheapify(self):
		yield from self.pop()
		yield from wait(10)
		yield from self.heapifydown(0)

	# return true if the value should be swapped with its parent
	def unordered(self, val, parent):
		if self.maxheap:
			return val > parent
		else:
			return val < parent

# wait for a certain number of frames
def wait(frames):
	for i in range(frames):
		yield

# linear interpolation between two numbers
def lerp(t, x1, x2):
	return (1 - t) * x1 + t * x2

# interpolation between two points
# used for swap animation
def interp(t, p1, p2):
	x1,y1 = p1
	x2,y2 = p2
	return (lerp(t, x1, x2), lerp(t, y1, y2))

pygame.init()

display = pygame.display.set_mode((640, 480), pygame.RESIZABLE)
clock = pygame.time.Clock()

# list of (animation, onremove)
animations = []

# define the animations for each problem

# max heap push
animation = []
heap = Heap([50, 30, 40, 10, 20], 3, True)
animation.append(heap.add())
animation.append(wait(60))
animation.append(heap.pushheapify(45))
animations.append((itertools.chain.from_iterable(animation), heap.remove()))

# max heap pop
animation = []
heap = Heap([90, 80, 70, 40, 60, 30, 50], 3, True)
animation.append(heap.add())
animation.append(wait(60))
animation.append(heap.popheapify())
animations.append((itertools.chain.from_iterable(animation), heap.remove()))

# min heap push
animation = []
heap = Heap([8, 10, 12, 14, 15], 3, False)
animation.append(heap.add())
animation.append(wait(60))
animation.append(heap.pushheapify(5))
animations.append((itertools.chain.from_iterable(animation), heap.remove()))

# min heap pop
animation = []
heap = Heap([4, 6, 8, 10, 12, 14, 16], 3, False)
animation.append(heap.add())
animation.append(wait(60))
animation.append(heap.popheapify())
animations.append((itertools.chain.from_iterable(animation), heap.remove()))

# construct max heap
animation = []
heap = Heap([], 4, True)
animation.append(heap.add())
animation.append(wait(60))
for x in [25, 40, 35, 50, 10, 45, 60, 20]:
    animation.append(heap.pushheapify(x))
    animation.append(wait(20))
animations.append((itertools.chain.from_iterable(animation), heap.remove()))

# construct min heap
animation = []
heap = Heap([], 4, False)
animation.append(heap.add())
animation.append(wait(60))
for x in [90, 70, 80, 60, 50, 40, 30, 20]:
    animation.append(heap.pushheapify(x))
    animation.append(wait(20))
animations.append((itertools.chain.from_iterable(animation), heap.remove()))

# main loop
animations = iter(animations)
animation = next(animations)
onremove = None

drawables = []
while True:
	for event in pygame.event.get():
		if event.type == pygame.QUIT: # close button
			sys.exit()
		if event.type == pygame.MOUSEBUTTONDOWN:
			# if the animation is done, run its cleanup and start the next animation
			if animation is None:
				if onremove is not None:
					[*onremove]
					onremove = None
				try:
					animation = next(animations)
				except StopIteration: # there are no more animations, so end the program
					sys.exit()

	if animation is not None:
		try:
			next(animation[0]) # update the animation by one frame
		except StopIteration: # animation is done
			onremove = animation[1]
			animation = None
	else:
		# no animation playing
		display.blit(font.render("Click to advance", True, BLACK), (10, 10))

	# draw the objects
	display.fill(WHITE)
	for drawable in drawables:
		drawable.draw(display)

	pygame.display.flip()
	clock.tick(60)

sys.exit()