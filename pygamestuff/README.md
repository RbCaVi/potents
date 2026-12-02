# random pygame stuff

i just put anything here

 - pygamebase - a template i copy and paste for making pygame projects
 - pggraph - draw large graphs and perform spring layout using the magic of opengl
 - statespace - use pggraph to render the state space graph of a sokoban puzzle
   - it should be adaptable to any statespace puzzle though (i think all the logic you need to change is in a few functions)
 - mod2d - a uhhh...... attempt... at making a roody 2d clone (i made like one feature)
 - nodes & nodemain - connectable nodes - meant to be for a sound pipeline or something like that
 - heap - visualization of min/max heap append and pop for a school assignment
 - gaming - um i guess this is supposed to be like a platforming game or something? it has a chunk loader type thing
 - worldgen - some experiments with 2d world generation - noise and random placement
 - characterbounds - i figured out how to draw (mostly accurate) rectangles around every character of text
   - it only took 2 hours and duplicating the text layout algorithm
   - in conclusion:
     - Font.metrics() does not take kerning or diacritics into account
     - Font.render() will shift the rendered text down if it has a lot of top diacritics / this does not shift text after a newline
     - Font.render() can in fact render newlines, despite the docs saying it is not supported
     - harfbuzz text shaping engine
 - func animate animfuncs - trying to make a visualization / i was inspired by caftaphata and tone palette / but i like computers so this will be like how does coding work