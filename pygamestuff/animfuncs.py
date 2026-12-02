import weakref
import threading
import contextlib

objs = {}
anims = {}

def addObject(obj):
	objs[id(obj)] = obj

def removeObject(obj):
	del objs[id(obj)]

def addAnim(anim):
	anims[id(anim)] = anim

def removeAnim(anim):
	del anims[id(anim)]

def createFrame(pos):
	pass

def createInterp(start, end):
	pass

animlock = threading.Lock() # animations are being updated
renderlock = threading.Lock() # animations are running
def awaitAnim():
	animlock.release()
	renderlock.acquire()
	renderlock.release()
	animlock.acquire()

# try to acquire the lock every frame
# if it is held, update animations
# unlock the renderlock momentarily after all animations are complete

stack = None

class Stack:
	chlidren: list[Frame]

	@property
	def top(self):
		return self.children[-1]

	def push(self, frame):
		self.children.append(frame)

	def pop(self):
		removeObject(self.children.pop())
	

class Frame(Object):
	variables: dict[str, Variable]
	anchor: Anchor

	def addvar(self, name):
		variables[name] = Variable()

	def draw(self, surface):
		pass
		# draw each variable and set its position so arrows can be drawn

class Variable:
	pos: Pos
	value: Any

	def draw(self, surface, pos):
		self.pos = pos
		surface.blit(font.render(str(val), True, (0, 0, 0)), ptr + (100, 0))

class Anim:
	def update(self):
		return True # done

def updateanims():
	for anim in anims.values():
		if anim.update():
			removeAnim(anim)

def op_add(out, a, b):
	pass

def op_malloc(ptr):
	pass

def op_setmem(ptr, x):
	pass
