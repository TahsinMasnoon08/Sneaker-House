const express = require("express");
const path = require("path");
const dotenv = require("dotenv");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { createClient } = require("@supabase/supabase-js");

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

app.disable("etag");

app.use(express.json({ limit: "10mb" }));
app.use(express.static(path.join(__dirname, "public")));

if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_KEY) {
  console.error("Missing SUPABASE_URL or SUPABASE_SERVICE_KEY in .env file");
  process.exit(1);
}

if (!process.env.JWT_SECRET) {
  console.error("Missing JWT_SECRET in .env file");
  process.exit(1);
}

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 8 * 1024 * 1024
  },
  fileFilter: (req, file, cb) => {
    if (!file.mimetype.startsWith("image/")) {
      return cb(new Error("Only image files are allowed"));
    }

    cb(null, true);
  }
});

function createToken(user) {
  return jwt.sign(
    {
      id: user.id,
      email: user.email,
      role: user.role
    },
    process.env.JWT_SECRET,
    {
      expiresIn: "7d"
    }
  );
}

async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || "";

    if (!authHeader.startsWith("Bearer ")) {
      return res.status(401).json({
        error: "Unauthorized",
        details: "Missing login token"
      });
    }

    const token = authHeader.replace("Bearer ", "");
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const { data: user, error } = await supabase
      .from("users")
      .select("id, name, email, phone, role, is_active, created_at")
      .eq("id", decoded.id)
      .single();

    if (error || !user) {
      return res.status(401).json({
        error: "Unauthorized",
        details: "User not found"
      });
    }

    if (!user.is_active) {
      return res.status(403).json({
        error: "Account disabled"
      });
    }

    req.user = user;
    next();
  } catch (error) {
    return res.status(401).json({
      error: "Unauthorized",
      details: "Invalid or expired token"
    });
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== "admin") {
    return res.status(403).json({
      error: "Forbidden",
      details: "Admin access required"
    });
  }

  next();
}

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/api/health", (req, res) => {
  res.json({
    message: "Sneaker House API is running"
  });
});

/* =========================
   AUTH ROUTES
========================= */

app.post("/api/auth/signup", async (req, res) => {
  try {
    const { name, email, phone, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        error: "Name, email and password are required"
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        error: "Password must be at least 6 characters"
      });
    }

    const cleanEmail = email.trim().toLowerCase();

    const { data: existingUser } = await supabase
      .from("users")
      .select("id")
      .eq("email", cleanEmail)
      .maybeSingle();

    if (existingUser) {
      return res.status(409).json({
        error: "Email already registered"
      });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const { data: user, error } = await supabase
      .from("users")
      .insert([
        {
          name: name.trim(),
          email: cleanEmail,
          phone: phone || "",
          password_hash: passwordHash,
          role: "customer",
          is_active: true
        }
      ])
      .select("id, name, email, phone, role, is_active, created_at")
      .single();

    if (error) throw error;

    const token = createToken(user);

    res.json({
      message: "Account created successfully",
      token,
      user
    });
  } catch (error) {
    console.error("Signup error:", error.message);
    res.status(500).json({
      error: "Failed to create account",
      details: error.message
    });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        error: "Email and password are required"
      });
    }

    const cleanEmail = email.trim().toLowerCase();

    const { data: user, error } = await supabase
      .from("users")
      .select("id, name, email, phone, password_hash, role, is_active, created_at")
      .eq("email", cleanEmail)
      .single();

    if (error || !user) {
      return res.status(401).json({
        error: "Invalid email or password"
      });
    }

    if (!user.is_active) {
      return res.status(403).json({
        error: "Account disabled"
      });
    }

    const passwordMatches = await bcrypt.compare(password, user.password_hash);

    if (!passwordMatches) {
      return res.status(401).json({
        error: "Invalid email or password"
      });
    }

    const safeUser = {
      id: user.id,
      name: user.name,
      email: user.email,
      phone: user.phone,
      role: user.role,
      is_active: user.is_active,
      created_at: user.created_at
    };

    const token = createToken(safeUser);

    res.json({
      message: "Login successful",
      token,
      user: safeUser
    });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({
      error: "Failed to login",
      details: error.message
    });
  }
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  res.json({
    user: req.user
  });
});

/* =========================
   PUBLIC PRODUCT ROUTES
========================= */

app.get("/api/products", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("products")
      .select(`
        id,
        name,
        brand,
        price,
        image_url,
        description,
        is_active,
        created_at,
        product_sizes (
          id,
          size,
          quantity
        ),
        product_images (
  id,
  image_url,
  is_main,
  sort_order,
  created_at
)
      `)
      .eq("is_active", true)
      .order("created_at", { ascending: false });

    if (error) throw error;

    res.json(data || []);
  } catch (error) {
    console.error("Error fetching products:", error.message);
    res.status(500).json({
      error: "Failed to fetch products",
      details: error.message
    });
  }
});

/* =========================
   ADMIN IMAGE ROUTES
========================= */

app.post(
  "/api/admin/upload-image",
  requireAuth,
  requireAdmin,
  upload.single("image"),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({
          error: "No image uploaded"
        });
      }

      const originalName = req.file.originalname || "product-image";
      const fileExt = originalName.split(".").pop();
      const safeExt = fileExt ? fileExt.toLowerCase() : "jpg";

      const fileName = `${Date.now()}-${Math.round(Math.random() * 1e9)}.${safeExt}`;
      const filePath = `products/${fileName}`;

      const { error: uploadError } = await supabase.storage
        .from("product-image")
        .upload(filePath, req.file.buffer, {
          contentType: req.file.mimetype,
          upsert: false
        });

      if (uploadError) throw uploadError;

      const { data } = supabase.storage
        .from("product-image")
        .getPublicUrl(filePath);

      res.json({
        message: "Image uploaded successfully",
        image_url: data.publicUrl
      });
    } catch (error) {
      console.error("Image upload error:", error.message);
      res.status(500).json({
        error: "Failed to upload image",
        details: error.message
      });
    }
  }
);

app.post(
  "/api/admin/upload-images",
  requireAuth,
  requireAdmin,
  upload.array("images", 8),
  async (req, res) => {
    try {
      if (!req.files || req.files.length === 0) {
        return res.status(400).json({
          error: "No images uploaded"
        });
      }

      const uploadedImages = [];

      for (const file of req.files) {
        const originalName = file.originalname || "product-image";
        const fileExt = originalName.split(".").pop();
        const safeExt = fileExt ? fileExt.toLowerCase() : "jpg";

        const fileName = `${Date.now()}-${Math.round(Math.random() * 1e9)}.${safeExt}`;
        const filePath = `products/${fileName}`;

        const { error: uploadError } = await supabase.storage
          .from("product-image")
          .upload(filePath, file.buffer, {
            contentType: file.mimetype,
            upsert: false
          });

        if (uploadError) throw uploadError;

        const { data } = supabase.storage
          .from("product-image")
          .getPublicUrl(filePath);

        uploadedImages.push(data.publicUrl);
      }

      res.json({
        message: "Images uploaded successfully",
        image_urls: uploadedImages
      });
    } catch (error) {
      console.error("Multiple image upload error:", error.message);
      res.status(500).json({
        error: "Failed to upload images",
        details: error.message
      });
    }
  }
);

/* =========================
   ADMIN PRODUCT ROUTES
========================= */

app.post("/api/admin/products", requireAuth, requireAdmin, async (req, res) => {
  try {
    const {
      name,
      brand,
      price,
      image_url,
      image_urls,
      description,
      sizes
    } = req.body;

    if (!name || !brand || !price) {
      return res.status(400).json({
        error: "Name, brand and price are required"
      });
    }

    const cleanImageUrls = Array.isArray(image_urls)
      ? image_urls.filter(Boolean)
      : [];

    const mainImageUrl = cleanImageUrls[0] || image_url || "";

    const { data: product, error: productError } = await supabase
      .from("products")
      .insert([
        {
          name: name.trim(),
          brand: brand.trim(),
          price: Number(price),
          image_url: mainImageUrl,
          description: description || "",
          is_active: true
        }
      ])
      .select()
      .single();

    if (productError) throw productError;

    if (Array.isArray(sizes) && sizes.length > 0) {
      const sizeRows = sizes
        .filter((item) => item.size)
        .map((item) => ({
          product_id: product.id,
          size: item.size,
          quantity: Number(item.quantity) || 0
        }));

      if (sizeRows.length > 0) {
        const { error: sizeError } = await supabase
          .from("product_sizes")
          .insert(sizeRows);

        if (sizeError) throw sizeError;
      }
    }

    if (cleanImageUrls.length > 0) {
      const imageRows = cleanImageUrls.map((url, index) => ({
  product_id: product.id,
  image_url: url,
  is_main: index === 0,
  sort_order: index + 1
}));

      const { error: imageError } = await supabase
        .from("product_images")
        .insert(imageRows);

      if (imageError) throw imageError;
    }

    res.json({
      message: "Product added successfully",
      product
    });
  } catch (error) {
    console.error("Add product error:", error.message);
    res.status(500).json({
      error: "Failed to add product",
      details: error.message
    });
  }
});

app.put("/api/admin/products/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { name, brand, price, image_url, description } = req.body;

    if (!name || !brand || !price) {
      return res.status(400).json({
        error: "Name, brand and price are required"
      });
    }

    const { data, error } = await supabase
      .from("products")
      .update({
        name: name.trim(),
        brand: brand.trim(),
        price: Number(price),
        image_url: image_url || "",
        description: description || ""
      })
      .eq("id", id)
      .select()
      .single();

    if (error) throw error;

    res.json({
      message: "Product updated successfully",
      product: data
    });
  } catch (error) {
    console.error("Update product error:", error.message);
    res.status(500).json({
      error: "Failed to update product",
      details: error.message
    });
  }
});

app.put("/api/admin/products/:id/images", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { image_urls } = req.body;

    if (!Array.isArray(image_urls) || image_urls.length === 0) {
      return res.status(400).json({
        error: "At least one image URL is required"
      });
    }

    const cleanImageUrls = image_urls.filter(Boolean);

    await supabase
      .from("product_images")
      .delete()
      .eq("product_id", id);

   const imageRows = cleanImageUrls.map((url, index) => ({
  product_id: id,
  image_url: url,
  is_main: index === 0,
  sort_order: index + 1
}));

    const { error: imageInsertError } = await supabase
      .from("product_images")
      .insert(imageRows);

    if (imageInsertError) throw imageInsertError;

    const { data: product, error: productUpdateError } = await supabase
      .from("products")
      .update({
        image_url: cleanImageUrls[0]
      })
      .eq("id", id)
      .select()
      .single();

    if (productUpdateError) throw productUpdateError;

    res.json({
      message: "Product images updated successfully",
      product
    });
  } catch (error) {
    console.error("Update product images error:", error.message);
    res.status(500).json({
      error: "Failed to update product images",
      details: error.message
    });
  }
});

app.delete("/api/admin/products/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    const { error: imageDeleteError } = await supabase
      .from("product_images")
      .delete()
      .eq("product_id", id);

    if (imageDeleteError) throw imageDeleteError;

    const { error: sizeDeleteError } = await supabase
      .from("product_sizes")
      .delete()
      .eq("product_id", id);

    if (sizeDeleteError) throw sizeDeleteError;

    const { error: productDeleteError } = await supabase
      .from("products")
      .delete()
      .eq("id", id);

    if (productDeleteError) throw productDeleteError;

    res.json({
      message: "Product deleted successfully"
    });
  } catch (error) {
    console.error("Delete product error:", error.message);
    res.status(500).json({
      error: "Failed to delete product",
      details: error.message
    });
  }
});

/* =========================
   ADMIN SIZE ROUTES
========================= */

app.post("/api/admin/products/:id/sizes", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { size, quantity } = req.body;

    if (!size) {
      return res.status(400).json({
        error: "Size is required"
      });
    }

    const { data, error } = await supabase
      .from("product_sizes")
      .insert([
        {
          product_id: id,
          size,
          quantity: Number(quantity) || 0
        }
      ])
      .select()
      .single();

    if (error) throw error;

    res.json({
      message: "Size added successfully",
      size: data
    });
  } catch (error) {
    console.error("Add size error:", error.message);
    res.status(500).json({
      error: "Failed to add size",
      details: error.message
    });
  }
});

app.put("/api/admin/sizes/:sizeId", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { sizeId } = req.params;
    const { size, quantity } = req.body;

    if (!size) {
      return res.status(400).json({
        error: "Size is required"
      });
    }

    const { data, error } = await supabase
      .from("product_sizes")
      .update({
        size,
        quantity: Number(quantity) || 0
      })
      .eq("id", sizeId)
      .select()
      .single();

    if (error) throw error;

    res.json({
      message: "Size updated successfully",
      size: data
    });
  } catch (error) {
    console.error("Update size error:", error.message);
    res.status(500).json({
      error: "Failed to update size",
      details: error.message
    });
  }
});

app.delete("/api/admin/sizes/:sizeId", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { sizeId } = req.params;

    const { error } = await supabase
      .from("product_sizes")
      .delete()
      .eq("id", sizeId);

    if (error) throw error;

    res.json({
      message: "Size deleted successfully"
    });
  } catch (error) {
    console.error("Delete size error:", error.message);
    res.status(500).json({
      error: "Failed to delete size",
      details: error.message
    });
  }
});

app.put("/api/admin/products/:id/images/order", requireAuth, requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { image_ids } = req.body;

    if (!Array.isArray(image_ids) || image_ids.length === 0) {
      return res.status(400).json({
        error: "Image IDs are required"
      });
    }

    const { data: images, error: fetchError } = await supabase
      .from("product_images")
      .select("id, image_url")
      .eq("product_id", id);

    if (fetchError) throw fetchError;

    const imageMap = new Map(images.map(img => [Number(img.id), img]));

    for (let index = 0; index < image_ids.length; index++) {
      const imageId = Number(image_ids[index]);

      const { error: updateError } = await supabase
        .from("product_images")
        .update({
          sort_order: index + 1,
          is_main: index === 0
        })
        .eq("id", imageId)
        .eq("product_id", id);

      if (updateError) throw updateError;
    }

    const firstImage = imageMap.get(Number(image_ids[0]));

    if (firstImage) {
      const { error: productUpdateError } = await supabase
        .from("products")
        .update({
          image_url: firstImage.image_url
        })
        .eq("id", id);

      if (productUpdateError) throw productUpdateError;
    }

    res.json({
      message: "Image order updated successfully"
    });
  } catch (error) {
    console.error("Update image order error:", error.message);
    res.status(500).json({
      error: "Failed to update image order",
      details: error.message
    });
  }
});

/* =========================
   ERROR HANDLER
========================= */

app.use((error, req, res, next) => {
  console.error("Server middleware error:", error.message);

  if (error instanceof multer.MulterError) {
    return res.status(400).json({
      error: "Upload error",
      details: error.message
    });
  }

  return res.status(400).json({
    error: error.message || "Server error"
  });
});

app.listen(PORT, () => {
  console.log(`Sneaker House running at http://localhost:${PORT}`);
});