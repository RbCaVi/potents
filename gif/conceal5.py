import gif2
import lzw

import itertools
import time

import numpy as np
import PIL.Image

# hide data in image data
# image data overflow is nuked by discord
# image data underflow is not even recognized by discord's gif recoder
# redundant pixels are nuked by discord (mostly? idk)
# frame positioning is nuked by discord

with open('cupcake.gif', 'rb') as f:
	gif = gif2.GIF.read(f)

def packblocks(data):
	blocks = []
	for i in range(0, len(data), 255):
		blocks.append(gif2.DataBlock(data[i:i + 255]))
	blocks.append(gif2.DataBlock(data[i:]))
	return gif2.DataBlocks(blocks)

resetcounter = itertools.cycle(range(4096))
next(resetcounter)
def choose(comlength):
	counter = next(resetcounter)
	#print('a', i, comlength, counter)
	if comlength == 1:
		return 0
	if counter == 0:
		#print('RESET')
		return 1
	if comlength < 3:
		return 0
	return comlength - 1

datastream = (bit == '1' for bit in itertools.chain.from_iterable(f'{b:>08b}' for b in open('lzw.py', 'rb').read()))
def getbits(count):
	n = 0
	for i in range(count):
		n <<= 1
		n += next(datastream, 0)
	return n

datastream2 = (bit == '1' for bit in itertools.chain.from_iterable(f'{b:>08b}' for b in open('conceal4.py', 'rb').read()))
def getbits2(count):
	n = 0
	for i in range(count):
		n <<= 1
		n += next(datastream2, 0)
	return n

gw,gh = gif.header.size
display = np.full((gh, gw), 256, dtype = np.int64)
colors = np.array(gif.header.gct.colors)

for i,block in enumerate(gif.blocks):
	print(f'block {i}: ', end = '')
	begin = time.time()
	match block:
		case gif2.ImageBlock():
			assert isinstance(gif.blocks[i - 1], gif2.GraphicControlExtensionBlock)
			gceb = gif.blocks[i - 1]
			(x,y),(w,h) = block.pos, block.size
			decoded = list(lzw.decompresslzwquick(block.initialcodesize + 1, lzw.unpacklzw(block.initialcodesize + 1, block.blocks.data)))
			pixels = np.array(decoded).reshape((h, w))
			displayarea = display[y:y + h, x:x + w]
			if gceb.hastransparent:
				cantrim = np.equal(pixels, displayarea) | np.equal(pixels, gceb.transparent)

				cols = np.any(~cantrim, axis = 0)
				rows = np.any(~cantrim, axis = 1)

				left = np.min(np.nonzero(cols))
				right = w - np.max(np.nonzero(cols)) - 1
				top = np.min(np.nonzero(rows))
				bottom = h - np.max(np.nonzero(rows)) - 1

				x += left
				w -= left
				y += top
				h -= top
				w -= right
				h -= bottom

				# use shape to handle bottom and right possibly being 0
				pixels = pixels[top:pixels.shape[0] - bottom, left:pixels.shape[1] - right]
				cantrim = cantrim[top:cantrim.shape[0] - bottom, left:cantrim.shape[1] - right]

				left = getbits2(2) if x >= 3 else 0
				top = getbits2(2) if y >= 3 else 0
				right = getbits2(2) if gw - (x + w) >= 3 else 0
				bottom = getbits2(2) if gh - (y + h) >= 3 else 0

				x -= left
				w += left
				y -= top
				h += top
				w += right
				h += bottom

				pixels = np.pad(pixels, ((top, bottom), (left, right)), constant_values = gceb.transparent)
				cantrim = np.pad(cantrim, ((top, bottom), (left, right)), constant_values = True)

				displayarea = display[y:y + h, x:x + w]
				cantransparent = cantrim & ~np.equal(displayarea, gceb.transparent) & np.less(displayarea, 1 << block.initialcodesize)

				cols = np.any(~cantrim, axis = 0)
				rows = np.any(~cantrim, axis = 1)

				left = np.min(np.nonzero(cols))
				right = w - np.max(np.nonzero(cols)) - 1
				top = np.min(np.nonzero(rows))
				bottom = h - np.max(np.nonzero(rows)) - 1
				
				print(left, right, top, bottom)

				nontransparent = np.zeros_like(cantransparent)
				np.place(nontransparent, cantransparent, [getbits(1) == 1 for _ in range(sum(sum(cantransparent)))])

				np.copyto(pixels, gceb.transparent, where = cantransparent & ~nontransparent)
				np.copyto(pixels, displayarea, where = nontransparent)

				block = block._replace(pos = (x, y), size = (w, h))
				np.copyto(displayarea, pixels, where = ~np.equal(pixels, gceb.transparent))
			else:
				displayarea[:] = pixels
			PIL.Image.fromarray(np.uint8(colors[display])).save(f'out/block{i}.png')
			gif.blocks[i - 1] = gif.blocks[i - 1]._replace()
			gif.blocks[i] = block._replace(blocks = packblocks(lzw.packlzw(block.initialcodesize + 1, lzw.compresslzw(block.initialcodesize + 1, [int(x) for x in pixels.flatten()], choose))))
	print(f'{time.time() - begin:4f} seconds')

print([*datastream])

with open('cupcake6.gif', 'wb') as f:
	gif2.GIF.write(f, gif)